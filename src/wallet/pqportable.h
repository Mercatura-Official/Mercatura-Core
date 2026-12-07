// Copyright (c) 2026 The Mercatura Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_PQPORTABLE_H
#define BITCOIN_WALLET_PQPORTABLE_H

#include <support/allocators/secure.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <optional>
#include <span>
#include <vector>

namespace wallet::pqportable {

/** Portable master seed recovery format, independent of consensus. */
inline constexpr uint32_t FORMAT_VERSION{1};

inline constexpr std::array<unsigned char, 8> SEED_MAGIC{
    'M', 'C', 'A', 'P', 'Q', 'S', 'E', 'D'
};

inline constexpr std::string_view SEED_AUTH_DOMAIN{
    "Mercatura/PQPortable/Seed/v1"
};

inline constexpr std::size_t GENESIS_SIZE{32};
inline constexpr std::size_t SEED_SIZE{32};
inline constexpr std::size_t MAC_SIZE{48};

inline constexpr std::size_t SEED_PAYLOAD_SIZE{
    SEED_MAGIC.size() + 6 * sizeof(uint32_t) +
    GENESIS_SIZE + SEED_SIZE
};

inline constexpr std::size_t SEED_RECORD_SIZE{
    SEED_PAYLOAD_SIZE + MAC_SIZE
};

// Canonical byte offsets in the version-1 seed record.
inline constexpr std::size_t SEED_MAGIC_OFFSET{0};
inline constexpr std::size_t SEED_VERSION_OFFSET{8};
inline constexpr std::size_t SEED_GENESIS_OFFSET{12};
inline constexpr std::size_t SEED_SCHEME_OFFSET{44};
inline constexpr std::size_t SEED_DERIVATION_OFFSET{48};
inline constexpr std::size_t SEED_ACCOUNT_OFFSET{52};
inline constexpr std::size_t SEED_EXTERNAL_OFFSET{56};
inline constexpr std::size_t SEED_INTERNAL_OFFSET{60};
inline constexpr std::size_t SEED_SECRET_OFFSET{64};
inline constexpr std::size_t SEED_MAC_OFFSET{96};

static_assert(SEED_SECRET_OFFSET + SEED_SIZE == SEED_MAC_OFFSET);
static_assert(SEED_MAC_OFFSET == SEED_PAYLOAD_SIZE);
static_assert(SEED_MAC_OFFSET + MAC_SIZE == SEED_RECORD_SIZE);

static_assert(SEED_PAYLOAD_SIZE == 96);
static_assert(SEED_RECORD_SIZE == 144);

using SecureBytes =
    std::vector<unsigned char, secure_allocator<unsigned char>>;

using GenesisBytes = std::array<unsigned char, GENESIS_SIZE>;

inline constexpr uint32_t SCHEME_VERSION{1};
inline constexpr uint32_t DERIVATION_VERSION{1};

/** Public deterministic wallet recovery metadata. */
struct SeedMetadata {
    GenesisBytes genesis{};
    uint32_t account{0};
    uint32_t next_external{0};
    uint32_t next_internal{0};

    bool operator==(const SeedMetadata&) const = default;
};

/** Decoded recovery material. Secret storage uses the secure allocator. */
struct DecodedSeed {
    SeedMetadata metadata;
    SecureBytes seed;
};

/** Encode a version-1 recovery record. */
[[nodiscard]] SecureBytes EncodeSeed(
    const SeedMetadata& metadata,
    std::span<const unsigned char, SEED_SIZE> seed);

/**
 * Decode and authenticate a version-1 recovery record.
 * Reject malformed records and records belonging to another network.
 * Wallet-specific recovery range limits are enforced by the caller.
 */
[[nodiscard]] std::optional<DecodedSeed> DecodeSeed(
    std::span<const unsigned char> record,
    const GenesisBytes& expected_genesis);

} // namespace wallet::pqportable

#endif // BITCOIN_WALLET_PQPORTABLE_H
