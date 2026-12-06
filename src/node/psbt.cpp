// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <coins.h>
#include <crypto/mercatura_pqkey.h>
#include <script/pqgroup_psbt.h>
#include <util/overflow.h>
#include <consensus/amount.h>
#include <consensus/tx_verify.h>
#include <node/psbt.h>
#include <policy/policy.h>
#include <policy/settings.h>
#include <tinyformat.h>

#include <numeric>
#include <limits>
#include <set>

namespace node {
PSBTAnalysis AnalyzePSBT(PartiallySignedTransaction psbtx, const mercaweave::IsolatedExecution* execution)
{
    // Go through each input and build status
    PSBTAnalysis result;

    bool calc_fee = true;

    CAmount in_amt = 0;

    if (!psbtx.tx) { result.SetInvalid("PSBT is not valid. Missing transaction"); return result; }
    result.inputs.resize(psbtx.tx->vin.size());

    if (!psbtx.tx || psbtx.inputs.size() != psbtx.tx->vin.size() || psbtx.inputs.empty()) {
        result.SetInvalid("PSBT is not valid. Missing transaction inputs");
        return result;
    }
    std::set<COutPoint> prevouts;
    for (const auto& input : psbtx.tx->vin) {
        if (!prevouts.insert(input.prevout).second) {
            result.SetInvalid("PSBT is not valid. Duplicate input prevout");
            return result;
        }
    }
    const bool grouped = mercaweave::psbt::HasGroupInputs(psbtx);
    if (grouped && !mercaweave::psbt::Supported(psbtx)) {
        result.SetInvalid("MercaWeave PSBT exceeds supported coordinator limits");
        return result;
    }
    std::vector<CTxOut> spent(psbtx.inputs.size());
    bool all_utxos = true;
    for (size_t i = 0; i < spent.size(); ++i) all_utxos &= psbtx.GetInputUTXO(spent[i], i);
    const bool native = grouped || std::any_of(spent.begin(), spent.end(), [](const CTxOut& out) {
        int version;
        std::vector<unsigned char> program;
        return out.scriptPubKey.IsWitnessProgram(version, program) && version == 2;
    });
    if (native && !mercaweave::psbt::Supported(psbtx)) {
        result.SetInvalid("Native PSBT exceeds supported analysis resource limits");
        return result;
    }
    std::optional<mercaweave::psbt::Inspection> group_info;
    bool group_metadata = true;
    if (grouped) {
        if (!execution) {
            result.SetInvalid("MercaWeave analysis requires active execution context");
            return result;
        }
        // Inspect public requirements before the strict coordinator. Missing
        // fields need an updater; present but inconsistent fields are invalid.
        for (size_t i = 0; i < spent.size(); ++i) {
            auto& analysis = result.inputs[i];
            int version;
            std::vector<unsigned char> program;
            if (spent[i].IsNull()) continue;
            if (!spent[i].scriptPubKey.IsWitnessProgram(version, program) || (version != 2 && version != 3)) {
                result.SetInvalid("MercaWeave coordinator supports only native witness-v2/v3 inputs");
                return result;
            }
            analysis.native_type = version == 3 ? "mercaweave" : "standard_pq";
            if (version == 3) {
                if (!mercaweave::psbt::Get(psbtx.inputs[i], 1)) analysis.missing_native.push_back("address_nonce");
                if (!mercaweave::psbt::Get(psbtx.inputs[i], 2) && !mercaweave::psbt::Get(psbtx.inputs[i], 3))
                    analysis.missing_native.push_back("group_public_key_or_reference");
            } else if (!GetMercaturaPQPSBTPublicKey(psbtx.inputs[i])) analysis.missing_native.push_back("public_key");
            group_metadata &= analysis.missing_native.empty();
        }
        if (all_utxos && group_metadata) {
            try {
                group_info = mercaweave::psbt::Inspect(psbtx, spent, *execution);
            } catch (const mercaweave::Failure&) {
                result.SetInvalid("MercaWeave PSBT has invalid or unsupported ownership, references, metadata or authorization");
                return result;
            }
            for (const auto& group : group_info->mapping.groups)
                for (const auto& member : group.members) result.inputs[member.index].group_anchor = group.anchor;
        }
    }

    const PrecomputedTransactionData txdata = PrecomputePSBTData(psbtx);

    for (unsigned int i = 0; i < psbtx.tx->vin.size(); ++i) {
        PSBTInput& input = psbtx.inputs[i];
        PSBTInputAnalysis& input_analysis = result.inputs[i];

        // We set next role here and ratchet backwards as required
        input_analysis.next = PSBTRole::EXTRACTOR;

        // Check for a UTXO
        CTxOut utxo;
        if (psbtx.GetInputUTXO(utxo, i)) {
            const auto sum = CheckedAdd(in_amt, utxo.nValue);
            if (!MoneyRange(utxo.nValue) || !sum || !MoneyRange(*sum)) {
                result.SetInvalid(strprintf("PSBT is not valid. Input %u has invalid value", i));
                return result;
            }
            in_amt = *sum;
            input_analysis.has_utxo = true;
        } else {
            if (input.non_witness_utxo && psbtx.tx->vin[i].prevout.n >= input.non_witness_utxo->vout.size()) {
                result.SetInvalid(strprintf("PSBT is not valid. Input %u specifies invalid prevout", i));
                return result;
            }
            input_analysis.has_utxo = false;
            input_analysis.is_final = false;
            input_analysis.next = PSBTRole::UPDATER;
            calc_fee = false;
        }

        if (!utxo.IsNull() && utxo.scriptPubKey.IsUnspendable()) {
            result.SetInvalid(strprintf("PSBT is not valid. Input %u spends unspendable output", i));
            return result;
        }

        if (grouped) {
            if (!input_analysis.has_utxo) input_analysis.missing_native.push_back("utxo");
            if (!group_info) {
                input_analysis.next = PSBTRole::UPDATER;
                if (input_analysis.missing_native.empty()) input_analysis.missing_native.push_back("group_context");
            } else {
                input_analysis.is_final = group_info->complete[i] && PSBTInputSigned(input);
                input_analysis.next = input_analysis.is_final ? PSBTRole::EXTRACTOR :
                    group_info->complete[i] ? PSBTRole::FINALIZER : PSBTRole::SIGNER;
                if (!group_info->complete[i]) input_analysis.missing_native.push_back(
                    input_analysis.native_type == "mercaweave" ? "group_signature" : "signature");
            }
            continue;
        }
        int version;
        std::vector<unsigned char> program;
        if (!utxo.IsNull() && utxo.scriptPubKey.IsWitnessProgram(version, program) && version == 2) {
            input_analysis.native_type = "standard_pq";
            if (PSBTInputSigned(input)) {
                if (!all_utxos) {
                    input_analysis.next = PSBTRole::UPDATER;
                    input_analysis.missing_native.push_back("prevout_context");
                } else if (!PSBTInputSignedAndVerified(psbtx, i, &txdata)) {
                    result.SetInvalid(strprintf("Standard PQ input %u has invalid final authorization", i));
                    return result;
                } else {
                    input_analysis.is_final = true;
                    input_analysis.next = PSBTRole::EXTRACTOR;
                }
                continue;
            }
            const auto* key = GetMercaturaPQPSBTPublicKey(input);
            if (!key) {
                input_analysis.next = PSBTRole::UPDATER;
                input_analysis.missing_native.push_back("public_key");
                continue;
            }
            MercaturaPQKeyCommitment commitment;
            if (program.size() != commitment.size() || !ComputeMercaturaPQKeyCommitmentV1(commitment, *key) ||
                !std::equal(commitment.begin(), commitment.end(), program.begin()) ||
                (input.sighash_type && *input.sighash_type != SIGHASH_DEFAULT)) {
                result.SetInvalid(strprintf("Standard PQ input %u has inconsistent public metadata", i));
                return result;
            }
            if (!all_utxos) {
                input_analysis.next = PSBTRole::UPDATER;
                input_analysis.missing_native.push_back("prevout_context");
            } else if (!GetMercaturaPQPSBTSignature(input)) {
                input_analysis.next = PSBTRole::SIGNER;
                input_analysis.missing_native.push_back("signature");
            } else if (SignPSBTInput(DUMMY_SIGNING_PROVIDER, psbtx, i, &txdata, SIGHASH_DEFAULT) != PSBTError::OK) {
                result.SetInvalid(strprintf("Standard PQ input %u has invalid signature", i));
                return result;
            } else input_analysis.next = PSBTRole::FINALIZER;
            continue;
        }

        // Populated final fields are not proof of valid authorization.
        const bool verified = PSBTInputSignedAndVerified(psbtx, i, &txdata);
        if (all_utxos && PSBTInputSigned(input) && !verified) {
            result.SetInvalid(strprintf("Input %u has invalid final authorization", i));
            return result;
        }
        if (!verified) {
            input_analysis.is_final = false;

            // Figure out what is missing
            SignatureData outdata;
            bool complete = SignPSBTInput(DUMMY_SIGNING_PROVIDER, psbtx, i, &txdata, std::nullopt, &outdata) == PSBTError::OK;

            // Things are missing
            if (!complete) {
                input_analysis.missing_pubkeys = outdata.missing_pubkeys;
                input_analysis.missing_redeem_script = outdata.missing_redeem_script;
                input_analysis.missing_witness_script = outdata.missing_witness_script;
                input_analysis.missing_sigs = outdata.missing_sigs;

                // If we are only missing signatures and nothing else, then next is signer
                if (outdata.missing_pubkeys.empty() && outdata.missing_redeem_script.IsNull() && outdata.missing_witness_script.IsNull() && !outdata.missing_sigs.empty()) {
                    input_analysis.next = PSBTRole::SIGNER;
                } else {
                    input_analysis.next = PSBTRole::UPDATER;
                }
            } else {
                input_analysis.next = PSBTRole::FINALIZER;
            }
        } else if (!utxo.IsNull()){
            input_analysis.is_final = true;
        }
    }

    // Calculate next role for PSBT by grabbing "minimum" PSBTInput next role
    result.next = PSBTRole::EXTRACTOR;
    for (unsigned int i = 0; i < psbtx.tx->vin.size(); ++i) {
        PSBTInputAnalysis& input_analysis = result.inputs[i];
        result.next = std::min(result.next, input_analysis.next);
    }
    assert(result.next > PSBTRole::CREATOR);

    if (calc_fee) {
        // Get the output amount
        CAmount out_amt = std::accumulate(psbtx.tx->vout.begin(), psbtx.tx->vout.end(), CAmount(0),
            [](CAmount a, const CTxOut& b) {
                const auto sum = CheckedAdd(a, b.nValue);
                if (!MoneyRange(a) || !MoneyRange(b.nValue) || !sum || !MoneyRange(*sum)) return CAmount(-1);
                return *sum;
            }
        );
        if (!MoneyRange(out_amt)) {
            result.SetInvalid("PSBT is not valid. Output amount invalid");
            return result;
        }

        // Get the fee
        CAmount fee = in_amt - out_amt;
        if (fee < 0) { result.SetInvalid("PSBT is not valid. Negative fee"); return result; }
        result.fee = fee;

        // Estimate the size
        CMutableTransaction mtx(*psbtx.tx);
        CCoinsView view_dummy;
        CCoinsViewCache view(&view_dummy);
        bool success = true;

        for (unsigned int i = 0; i < psbtx.tx->vin.size(); ++i) {
            PSBTInput& input = psbtx.inputs[i];
            Coin newcoin;

            if (!psbtx.GetInputUTXO(newcoin.out, i)) { success = false; break; }
            if (grouped) {
                if (!group_info) { success = false; break; }
                mtx.vin[i] = group_info->tx.vin[i];
            } else if (result.inputs[i].native_type == "standard_pq") {
                if (result.inputs[i].is_final || result.inputs[i].next == PSBTRole::FINALIZER) {
                    mtx.vin[i].scriptSig = input.final_script_sig;
                    mtx.vin[i].scriptWitness = input.final_script_witness;
                } else if (const auto* key = GetMercaturaPQPSBTPublicKey(input)) {
                    // Resource-only placeholder: never passed to verification,
                    // returned as authorization, or stored in the source PSBT.
                    mtx.vin[i].scriptWitness.stack = {std::vector<unsigned char>(MERCATURA_MLDSA65_SIGNATURE_SIZE), *key};
                } else { success = false; break; }
            } else if (SignPSBTInput(DUMMY_SIGNING_PROVIDER, psbtx, i, nullptr, std::nullopt) == PSBTError::OK) {
                mtx.vin[i].scriptSig = input.final_script_sig;
                mtx.vin[i].scriptWitness = input.final_script_witness;
            } else { success = false; break; }
            {
                newcoin.nHeight = 1;
                view.AddCoin(psbtx.tx->vin[i].prevout, std::move(newcoin), true);
            }
        }

            if (success) {
                CTransaction ctx = CTransaction(mtx);
                const int64_t sigop_cost{GetTransactionSigOpCost(ctx, view, STANDARD_SCRIPT_VERIFY_FLAGS)};
                const size_t vsize{static_cast<size_t>(GetVirtualTransactionSize(ctx, sigop_cost, ::nBytesPerSigOp))};
                const size_t fee_size{static_cast<size_t>(GetTransactionFeeSize(ctx, sigop_cost, ::nBytesPerSigOp))};

                result.estimated_vsize = vsize;
                result.estimated_fee_size = fee_size;

                // Check both the size conversion and the per-1000-byte
                // representation before CFeeRate's exact rational evaluation.
                // Splitting quotient/remainder avoids multiplying fee by 1000.
                if (fee_size == 0 || fee_size > static_cast<size_t>(std::numeric_limits<int32_t>::max())) {
                    result.SetInvalid("Estimated fee size exceeds supported representation");
                    return result;
                }
                const CAmount quotient = fee / fee_size;
                const CAmount remainder = fee % fee_size;
                if (quotient > std::numeric_limits<CAmount>::max() / 1000 ||
                    !CheckedAdd(quotient * 1000, (remainder * 1000) / static_cast<CAmount>(fee_size))) {
                    result.SetInvalid("Estimated fee rate exceeds signed 64-bit representation");
                    return result;
                }
                // Full serialized bytes, including witness; compatibility vsize
                // remains a separate result and never supplies the fee divisor.
                result.estimated_feerate = CFeeRate(fee, static_cast<int32_t>(fee_size));
            }

    }

    return result;
}
} // namespace node
