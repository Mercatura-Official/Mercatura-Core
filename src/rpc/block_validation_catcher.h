// Copyright (c) 2026 The Mercatura Core developers
// Distributed under the MIT software license, see the accompanying file COPYING.
#ifndef BITCOIN_RPC_BLOCK_VALIDATION_CATCHER_H
#define BITCOIN_RPC_BLOCK_VALIDATION_CATCHER_H

#include <consensus/validation.h>
#include <sync.h>
#include <validationinterface.h>

#include <memory>
#include <optional>
#include <utility>

/** Submission-local observer. A header hash does not identify a supplied body.
 * Keep the exact submitted object alive, including through late invocations.
 * Disk-loaded or other callers' objects are not this submission's validation.
 */
class SubmitBlockStateCatcher final : public CValidationInterface {
    const std::shared_ptr<const CBlock> m_block;
    mutable Mutex m_mutex;
    std::optional<BlockValidationState> m_state GUARDED_BY(m_mutex);

    void BlockChecked(const std::shared_ptr<const CBlock>& block, const BlockValidationState& state) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex) override
    {
        if (block != m_block) return;
        LOCK(m_mutex);
        // First observation wins. Active/background chainstate notifications
        // must not replace the result already observed for this submission.
        if (!m_state) m_state = state;
    }

public:
    explicit SubmitBlockStateCatcher(std::shared_ptr<const CBlock> block) : m_block{std::move(block)} {}

    /** Leaf lock only: never call validation, registration or cs_main while held. */
    std::optional<BlockValidationState> GetState() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        LOCK(m_mutex);
        return m_state;
    }
};

#endif // BITCOIN_RPC_BLOCK_VALIDATION_CATCHER_H
