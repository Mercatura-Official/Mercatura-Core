// Copyright (c) 2026 The Mercatura Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/pqportable.h>

#include <crypto/common.h>
#include <crypto/hmac_sha3_384.h>
#include <streams.h>

#include <algorithm>
#include <utility>

namespace wallet::pqportable {
namespace {

SecureBytes ComputeSeedMAC(
    std::span<const unsigned char, SEED_PAYLOAD_SIZE> payload)
{
    const auto seed = payload.subspan<SEED_SECRET_OFFSET, SEED_SIZE>();
    const auto genesis = payload.subspan<SEED_GENESIS_OFFSET, GENESIS_SIZE>();

    SecureBytes auth_key(MAC_SIZE);
    SecureBytes mac(MAC_SIZE);

    const std::span<const unsigned char> domain{
        reinterpret_cast<const unsigned char*>(SEED_AUTH_DOMAIN.data()),
        SEED_AUTH_DOMAIN.size()
    };

    CHMAC_SHA3_384(seed.data(), seed.size())
        .Write(domain)
        .Write(genesis)
        .Finalize(auth_key);

    CHMAC_SHA3_384(auth_key.data(), auth_key.size())
        .Write(payload)
        .Finalize(mac);

    return mac;
}


SecureBytes ComputePrivateKeyMAC(
    std::span<const unsigned char, PRIVATE_KEY_PAYLOAD_SIZE> payload)
{
    const auto seed =
        payload.subspan<PRIVATE_KEY_SECRET_OFFSET, SEED_SIZE>();

    const auto genesis =
        payload.subspan<PRIVATE_KEY_GENESIS_OFFSET, GENESIS_SIZE>();

    SecureBytes auth_key(MAC_SIZE);
    SecureBytes mac(MAC_SIZE);

    const std::span<const unsigned char> domain{
        reinterpret_cast<const unsigned char*>(
            PRIVATE_KEY_AUTH_DOMAIN.data()),
        PRIVATE_KEY_AUTH_DOMAIN.size()
    };

    CHMAC_SHA3_384(seed.data(), seed.size())
        .Write(domain)
        .Write(genesis)
        .Finalize(auth_key);

    CHMAC_SHA3_384(auth_key.data(), auth_key.size())
        .Write(payload)
        .Finalize(mac);

    return mac;
}

/** Compare every MAC byte without an early mismatch return. */
bool EqualMAC(
    std::span<const unsigned char, MAC_SIZE> a,
    std::span<const unsigned char, MAC_SIZE> b)
{
    unsigned int difference{0};

    for (std::size_t i = 0; i < MAC_SIZE; ++i) {
        difference |= static_cast<unsigned int>(a[i] ^ b[i]);
    }

    return difference == 0;
}

} // namespace

SecureBytes EncodeSeed(
    const SeedMetadata& metadata,
    std::span<const unsigned char, SEED_SIZE> seed)
{
    SecureBytes record(SEED_RECORD_SIZE);

    std::copy(SEED_MAGIC.begin(), SEED_MAGIC.end(),
              record.begin() + SEED_MAGIC_OFFSET);

    WriteLE32(record.data() + SEED_VERSION_OFFSET, FORMAT_VERSION);

    std::copy(metadata.genesis.begin(), metadata.genesis.end(),
              record.begin() + SEED_GENESIS_OFFSET);

    WriteLE32(record.data() + SEED_SCHEME_OFFSET, SCHEME_VERSION);
    WriteLE32(record.data() + SEED_DERIVATION_OFFSET, DERIVATION_VERSION);
    WriteLE32(record.data() + SEED_ACCOUNT_OFFSET, metadata.account);
    WriteLE32(record.data() + SEED_EXTERNAL_OFFSET, metadata.next_external);
    WriteLE32(record.data() + SEED_INTERNAL_OFFSET, metadata.next_internal);

    std::copy(seed.begin(), seed.end(),
              record.begin() + SEED_SECRET_OFFSET);

    const auto payload =
        std::span<const unsigned char>{record}.first<SEED_PAYLOAD_SIZE>();

    const auto mac = ComputeSeedMAC(payload);

    std::copy(mac.begin(), mac.end(),
              record.begin() + SEED_MAC_OFFSET);

    return record;
}

std::optional<DecodedSeed> DecodeSeed(
    std::span<const unsigned char> record,
    const GenesisBytes& expected_genesis)
{
    if (record.size() != SEED_RECORD_SIZE) {
        return std::nullopt;
    }

    if (!std::equal(SEED_MAGIC.begin(), SEED_MAGIC.end(),
                    record.begin() + SEED_MAGIC_OFFSET)) {
        return std::nullopt;
    }

    if (ReadLE32(record.data() + SEED_VERSION_OFFSET) != FORMAT_VERSION ||
        ReadLE32(record.data() + SEED_SCHEME_OFFSET) != SCHEME_VERSION ||
        ReadLE32(record.data() + SEED_DERIVATION_OFFSET) != DERIVATION_VERSION) {
        return std::nullopt;
    }

    if (!std::equal(expected_genesis.begin(), expected_genesis.end(),
                    record.begin() + SEED_GENESIS_OFFSET)) {
        return std::nullopt;
    }

    const auto payload = record.first<SEED_PAYLOAD_SIZE>();
    const auto supplied_mac = record.subspan<SEED_MAC_OFFSET, MAC_SIZE>();
    const auto computed_mac = ComputeSeedMAC(payload);

    if (!EqualMAC(supplied_mac,
                  std::span<const unsigned char>{computed_mac}.first<MAC_SIZE>())) {
        return std::nullopt;
    }

    DecodedSeed decoded;

    decoded.metadata.genesis = expected_genesis;
    decoded.metadata.account = ReadLE32(record.data() + SEED_ACCOUNT_OFFSET);
    decoded.metadata.next_external = ReadLE32(record.data() + SEED_EXTERNAL_OFFSET);
    decoded.metadata.next_internal = ReadLE32(record.data() + SEED_INTERNAL_OFFSET);

    const auto seed = record.subspan<SEED_SECRET_OFFSET, SEED_SIZE>();
    decoded.seed.assign(seed.begin(), seed.end());

    return std::optional<DecodedSeed>{std::move(decoded)};
}


SecureBytes EncodePrivateKey(
    const PrivateKeyMetadata& metadata,
    std::span<const unsigned char, SEED_SIZE> seed)
{
    SecureBytes record(PRIVATE_KEY_RECORD_SIZE);

    std::copy(PRIVATE_KEY_MAGIC.begin(), PRIVATE_KEY_MAGIC.end(),
              record.begin() + PRIVATE_KEY_MAGIC_OFFSET);

    WriteLE32(record.data() + PRIVATE_KEY_VERSION_OFFSET,
              FORMAT_VERSION);

    std::copy(metadata.genesis.begin(), metadata.genesis.end(),
              record.begin() + PRIVATE_KEY_GENESIS_OFFSET);

    WriteLE32(record.data() + PRIVATE_KEY_SCHEME_OFFSET,
              SCHEME_VERSION);

    std::copy(metadata.commitment.begin(), metadata.commitment.end(),
              record.begin() + PRIVATE_KEY_COMMITMENT_OFFSET);

    std::copy(seed.begin(), seed.end(),
              record.begin() + PRIVATE_KEY_SECRET_OFFSET);

    const auto payload =
        std::span<const unsigned char>{record}
            .first<PRIVATE_KEY_PAYLOAD_SIZE>();

    const auto mac = ComputePrivateKeyMAC(payload);

    std::copy(mac.begin(), mac.end(),
              record.begin() + PRIVATE_KEY_MAC_OFFSET);

    return record;
}

std::optional<DecodedPrivateKey> DecodePrivateKey(
    std::span<const unsigned char> record,
    const GenesisBytes& expected_genesis)
{
    if (record.size() != PRIVATE_KEY_RECORD_SIZE) {
        return std::nullopt;
    }

    if (!std::equal(PRIVATE_KEY_MAGIC.begin(),
                    PRIVATE_KEY_MAGIC.end(),
                    record.begin() + PRIVATE_KEY_MAGIC_OFFSET)) {
        return std::nullopt;
    }

    if (ReadLE32(record.data() + PRIVATE_KEY_VERSION_OFFSET) !=
            FORMAT_VERSION ||
        ReadLE32(record.data() + PRIVATE_KEY_SCHEME_OFFSET) !=
            SCHEME_VERSION) {
        return std::nullopt;
    }

    if (!std::equal(expected_genesis.begin(), expected_genesis.end(),
                    record.begin() + PRIVATE_KEY_GENESIS_OFFSET)) {
        return std::nullopt;
    }

    const auto computed_mac = ComputePrivateKeyMAC(
        record.first<PRIVATE_KEY_PAYLOAD_SIZE>());

    if (!EqualMAC(
            record.subspan<PRIVATE_KEY_MAC_OFFSET, MAC_SIZE>(),
            std::span<const unsigned char>{computed_mac}
                .first<MAC_SIZE>())) {
        return std::nullopt;
    }

    DecodedPrivateKey decoded;
    decoded.metadata.genesis = expected_genesis;

    const auto commitment =
        record.subspan<PRIVATE_KEY_COMMITMENT_OFFSET,
                       PRIVATE_KEY_COMMITMENT_SIZE>();

    std::copy(commitment.begin(), commitment.end(),
              decoded.metadata.commitment.begin());

    const auto seed =
        record.subspan<PRIVATE_KEY_SECRET_OFFSET, SEED_SIZE>();

    decoded.seed.assign(seed.begin(), seed.end());

    return std::optional<DecodedPrivateKey>{std::move(decoded)};
}


std::optional<std::vector<unsigned char>> EncodeGroupRecords(
    const PQGroupRecords& records)
{
    if (records.issued.empty() || !records.StructurallyValid()) {
        return std::nullopt;
    }

    DataStream payload;
    payload << records;

    const std::size_t count_size =
        records.issued.size() < 253 ? 1 : 3;

    const std::size_t expected_size =
        GROUP_COUNT_OFFSET + count_size +
        records.issued.size() * GROUP_ENTRY_SIZE + MAC_SIZE;

    if (payload.size() + GROUP_HEADER_SIZE != expected_size ||
        expected_size > GROUP_MAX_RECORD_SIZE) {
        return std::nullopt;
    }

    std::vector<unsigned char> result(expected_size);

    std::copy(GROUP_MAGIC.begin(), GROUP_MAGIC.end(), result.begin());

    WriteLE32(result.data() + GROUP_MAGIC.size(), FORMAT_VERSION);

    std::transform(payload.begin(), payload.end(),
        result.begin() + GROUP_HEADER_SIZE,
        [](std::byte value) {
            return std::to_integer<unsigned char>(value);
        });

    return result;
}

std::optional<PQGroupRecords> DecodeGroupRecords(
    std::span<const unsigned char> record,
    const GenesisBytes& expected_genesis)
{
    if (record.size() < GROUP_MIN_RECORD_SIZE ||
        record.size() > GROUP_MAX_RECORD_SIZE ||
        !std::equal(GROUP_MAGIC.begin(), GROUP_MAGIC.end(),
                    record.begin()) ||
        ReadLE32(record.data() + GROUP_MAGIC.size()) !=
            FORMAT_VERSION) {
        return std::nullopt;
    }

    if (ReadLE32(record.data() + 12) != 1 ||
        ReadLE32(record.data() + 16) != 1 ||
        !std::equal(expected_genesis.begin(), expected_genesis.end(),
                    record.begin() + 20)) {
        return std::nullopt;
    }

    // Validate the canonical count and exact byte length before
    // allocating or deserializing the issued-record vector.
    std::size_t count = record[GROUP_COUNT_OFFSET];
    std::size_t count_size{1};

    if (count == 253) {
        count = ReadLE16(record.data() + GROUP_COUNT_OFFSET + 1);
        count_size = 3;
        if (count < 253) return std::nullopt;
    } else if (count > 253) {
        return std::nullopt;
    }

    if (count == 0 ||
        count > PQGroupRecords::MAX_RECORDS ||
        record.size() != GROUP_COUNT_OFFSET + count_size +
            count * GROUP_ENTRY_SIZE + MAC_SIZE) {
        return std::nullopt;
    }

    try {
        SpanReader reader{
            std::as_bytes(record.subspan(GROUP_HEADER_SIZE))};

        PQGroupRecords decoded;
        reader >> decoded;

        if (!reader.empty() ||
            decoded.genesis != expected_genesis ||
            decoded.issued.size() != count ||
            !decoded.StructurallyValid()) {
            return std::nullopt;
        }

        return decoded;
    } catch (const std::ios_base::failure&) {
        return std::nullopt;
    }
}

} // namespace wallet::pqportable
