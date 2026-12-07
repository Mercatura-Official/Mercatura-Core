// Copyright (c) 2026 The Mercatura Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_PQPORTABLE_FILE_H
#define BITCOIN_WALLET_PQPORTABLE_FILE_H

#include <util/fs.h>
#include <util/result.h>
#include <wallet/pqportable.h>

#include <cstddef>
#include <span>

namespace wallet::pqportable {

/**
 * Write a plaintext portable secret record to a protected file.
 *
 * Existing destinations must never be replaced.
 * Publish only after the complete record has been written and synced.
 * Reject unsafe filesystem objects and permissions.
 */
[[nodiscard]] util::Result<void> WriteProtectedFile(
    const fs::path& path,
    std::span<const unsigned char> record);

/**
 * Read a protected portable secret record into secure memory.
 *
 * Reject unsafe filesystem objects, permissions, and records
 * outside the specified inclusive size bounds.
 */
[[nodiscard]] util::Result<SecureBytes> ReadProtectedFile(
    const fs::path& path,
    std::size_t minimum_size,
    std::size_t maximum_size);

/**
 * Read protected public recovery metadata without using locked memory.
 * All filesystem and size protections remain identical to secret reads.
 * Never use this interface for master seeds or private keys.
 */
[[nodiscard]] util::Result<std::vector<unsigned char>>
ReadProtectedMetadataFile(
    const fs::path& path,
    std::size_t minimum_size,
    std::size_t maximum_size);

} // namespace wallet::pqportable

#endif // BITCOIN_WALLET_PQPORTABLE_FILE_H
