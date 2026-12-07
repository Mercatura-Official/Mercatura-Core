// Copyright (c) 2026 The Mercatura Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/pqportable.h>
#include <wallet/pqportable_file.h>

#ifndef WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif


#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>

#include <boost/test/unit_test.hpp>

namespace wallet {
namespace {

using namespace pqportable;

struct ReferenceVector {
    const char* name;
    const char* seed;
    const char* genesis;
    uint32_t account;
    uint32_t external;
    uint32_t internal;
    const char* record;
};

// Independently generated using Python hashlib and hmac.
constexpr ReferenceVector VECTORS[]{
    {
        "zero",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        0U, 0U, 0U,
        "4d4341505153454401000000000000000000000000000000000000000000000000000000"
        "000000000000000001000000010000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000a1c1e95c86cb0a9a5dcab847"
        "3cf9a3bccd148792cc6e471f39f69f96222028053179002cf28d4f92ef8e4d9f750d36ed",
    },
    {
        "incremental",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
        0U, 10U, 20U,
        "4d4341505153454401000000202122232425262728292a2b2c2d2e2f3031323334353637"
        "38393a3b3c3d3e3f0100000001000000000000000a000000140000000001020304050607"
        "08090a0b0c0d0e0f101112131415161718191a1b1c1d1e1fc56669f1d37698d9e2ca8e5f"
        "68a3dbe9afbc0ed1ed12b5290f12779bfd643ed27c97d8045161c527715436b80455edf7",
    },
    {
        "nonzero-account",
        "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100",
        "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5",
        7U, 100U, 200U,
        "4d4341505153454401000000a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5"
        "a5a5a5a5a5a5a5a501000000010000000700000064000000c80000001f1e1d1c1b1a1918"
        "17161514131211100f0e0d0c0b0a090807060504030201000f21ba13096a7071c7d21ecd"
        "0f1d46fb532edeebbdcdfe14fc07539db7944e0017035e8220218be9d3a6609e5000d70f",
    },
    {
        "integer-boundary",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "5555555555555555555555555555555555555555555555555555555555555555",
        4294967295U, 4294967295U, 4294967295U,
        "4d4341505153454401000000555555555555555555555555555555555555555555555555"
        "55555555555555550100000001000000ffffffffffffffffffffffffffffffffffffffff"
        "ffffffffffffffffffffffffffffffffffffffffffffffffc5b5ce18917fdcb301cccbb8"
        "ef2089ac5b636128d8d83fa01ea75293fccf10a7e809425d8cfe28c60be5c0fb0cbfe9c2",
    },

};

SeedMetadata MakeMetadata(const ReferenceVector& vector)
{
    SeedMetadata metadata;
    const auto genesis = ParseHex(vector.genesis);

    BOOST_REQUIRE_EQUAL(genesis.size(), GENESIS_SIZE);

    std::copy(genesis.begin(), genesis.end(), metadata.genesis.begin());

    metadata.account = vector.account;
    metadata.next_external = vector.external;
    metadata.next_internal = vector.internal;

    return metadata;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pqportable_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(reference_vectors)
{
    for (const auto& vector : VECTORS) {
        BOOST_TEST_CONTEXT(vector.name) {
            const auto metadata = MakeMetadata(vector);
            const auto seed = ParseHex(vector.seed);
            const auto expected = ParseHex(vector.record);

            BOOST_REQUIRE_EQUAL(seed.size(), SEED_SIZE);
            BOOST_REQUIRE_EQUAL(expected.size(), SEED_RECORD_SIZE);

            const auto encoded = EncodeSeed(
                metadata,
                std::span<const unsigned char>{seed}.first<SEED_SIZE>());

            BOOST_REQUIRE_EQUAL(encoded.size(), SEED_RECORD_SIZE);

            BOOST_CHECK_EQUAL_COLLECTIONS(
                encoded.begin(), encoded.end(),
                expected.begin(), expected.end());

            const auto decoded = DecodeSeed(encoded, metadata.genesis);

            BOOST_REQUIRE(decoded.has_value());
            BOOST_CHECK(decoded->metadata == metadata);

            BOOST_CHECK_EQUAL_COLLECTIONS(
                decoded->seed.begin(), decoded->seed.end(),
                seed.begin(), seed.end());

            const auto reencoded = EncodeSeed(
                decoded->metadata,
                std::span<const unsigned char>{decoded->seed}.first<SEED_SIZE>());

            BOOST_CHECK_EQUAL_COLLECTIONS(
                encoded.begin(), encoded.end(),
                reencoded.begin(), reencoded.end());
        }
    }
}

BOOST_AUTO_TEST_CASE(reject_corrupted_bytes)
{
    for (const auto& vector : VECTORS) {
        const auto metadata = MakeMetadata(vector);
        const auto original = ParseHex(vector.record);

        BOOST_REQUIRE_EQUAL(original.size(), SEED_RECORD_SIZE);

        for (std::size_t i = 0; i < original.size(); ++i) {
            for (unsigned int bit = 0; bit < 8; ++bit) {
                auto corrupted = original;
                corrupted[i] ^= static_cast<unsigned char>(1U << bit);

                BOOST_CHECK(!DecodeSeed(corrupted, metadata.genesis));
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(reject_incorrect_lengths)
{
    const auto metadata = MakeMetadata(VECTORS[1]);
    const auto record = ParseHex(VECTORS[1].record);

    for (std::size_t size = 0; size < SEED_RECORD_SIZE; ++size) {
        BOOST_CHECK(!DecodeSeed(
            std::span<const unsigned char>{record}.first(size),
            metadata.genesis));
    }

    auto oversized = record;

    for (std::size_t i = 0; i < 16; ++i) {
        oversized.push_back(0);
        BOOST_CHECK(!DecodeSeed(oversized, metadata.genesis));
    }
}

BOOST_AUTO_TEST_CASE(reject_wrong_network)
{
    for (const auto& vector : VECTORS) {
        const auto metadata = MakeMetadata(vector);
        const auto record = ParseHex(vector.record);

        auto wrong_genesis = metadata.genesis;
        wrong_genesis[0] ^= 1;

        BOOST_CHECK(!DecodeSeed(record, wrong_genesis));
        BOOST_CHECK(DecodeSeed(record, metadata.genesis).has_value());
    }
}


#ifndef WIN32

BOOST_AUTO_TEST_CASE(protected_file_roundtrip)
{
    const auto directory = m_path_root / "portable-secure";
    BOOST_REQUIRE(fs::create_directory(directory));
    BOOST_REQUIRE_EQUAL(chmod(directory.c_str(), 0700), 0);

    const auto path = directory / "seed.dat";

    SecureBytes original(SEED_RECORD_SIZE, 0x42);
    SecureBytes replacement(SEED_RECORD_SIZE, 0x73);

    BOOST_REQUIRE(WriteProtectedFile(path, original));

    struct stat st{};
    BOOST_REQUIRE_EQUAL(lstat(path.c_str(), &st), 0);
    BOOST_CHECK(S_ISREG(st.st_mode));
    BOOST_CHECK_EQUAL(st.st_mode & 07777, 0600);
    BOOST_CHECK_EQUAL(st.st_nlink, 1);
    BOOST_CHECK_EQUAL(st.st_uid, geteuid());

    const auto loaded = ReadProtectedFile(
        path, SEED_RECORD_SIZE, SEED_RECORD_SIZE);

    BOOST_REQUIRE(loaded);
    BOOST_CHECK(*loaded == original);

    // Existing destinations must never be overwritten.
    BOOST_CHECK(!WriteProtectedFile(path, replacement));

    const auto unchanged = ReadProtectedFile(
        path, SEED_RECORD_SIZE, SEED_RECORD_SIZE);

    BOOST_REQUIRE(unchanged);
    BOOST_CHECK(*unchanged == original);

    // Invalid size bounds and missing files.
    BOOST_CHECK(!ReadProtectedFile(path, 0, SEED_RECORD_SIZE));
    BOOST_CHECK(!ReadProtectedFile(path, 200, 100));
    BOOST_CHECK(!ReadProtectedFile(path, 145, 200));
    BOOST_CHECK(!ReadProtectedFile(path, 1, 143));

    BOOST_CHECK(!ReadProtectedFile(
        directory / "missing.dat", 1, 200));

    BOOST_CHECK(!WriteProtectedFile(
        directory / "empty.dat",
        std::span<const unsigned char>{}));

    // No abandoned temporary files after failed publication.
    size_t files{0};

    for (const auto& entry : fs::directory_iterator(directory)) {
        BOOST_CHECK(entry.path() == path);
        ++files;
    }

    BOOST_CHECK_EQUAL(files, 1U);
}

BOOST_AUTO_TEST_CASE(protected_file_unsafe_objects)
{
    const auto directory = m_path_root / "portable-unsafe";
    BOOST_REQUIRE(fs::create_directory(directory));
    BOOST_REQUIRE_EQUAL(chmod(directory.c_str(), 0700), 0);

    const auto path = directory / "seed.dat";

    SecureBytes record(SEED_RECORD_SIZE, 0x57);

    BOOST_REQUIRE(WriteProtectedFile(path, record));

    const auto read = [&](const fs::path& file) {
        return ReadProtectedFile(
            file, SEED_RECORD_SIZE, SEED_RECORD_SIZE);
    };

    // Reject group/world-readable secret files.
    BOOST_REQUIRE_EQUAL(chmod(path.c_str(), 0644), 0);
    BOOST_CHECK(!read(path));

    BOOST_REQUIRE_EQUAL(chmod(path.c_str(), 0600), 0);
    BOOST_REQUIRE(read(path));

    // Reject hard-linked files.
    const auto hardlink = directory / "hardlink.dat";

    BOOST_REQUIRE_EQUAL(
        link(path.c_str(), hardlink.c_str()), 0);

    BOOST_CHECK(!read(path));
    BOOST_CHECK(!read(hardlink));

    BOOST_REQUIRE(fs::remove(hardlink));
    BOOST_REQUIRE(read(path));

    // Reject symbolic links for import and export.
    const auto symlink_path = directory / "symlink.dat";

    BOOST_REQUIRE_EQUAL(
        symlink(path.c_str(), symlink_path.c_str()), 0);

    BOOST_CHECK(!read(symlink_path));
    BOOST_CHECK(!WriteProtectedFile(symlink_path, record));

    // Reject directories and named pipes as secret files.
    BOOST_CHECK(!read(directory));

    const auto fifo = directory / "fifo.dat";

    BOOST_REQUIRE_EQUAL(mkfifo(fifo.c_str(), 0600), 0);
    BOOST_CHECK(!read(fifo));
    BOOST_CHECK(!WriteProtectedFile(fifo, record));

    // Reject a non-private parent directory.
    BOOST_REQUIRE_EQUAL(chmod(directory.c_str(), 0755), 0);

    BOOST_CHECK(!read(path));
    BOOST_CHECK(!WriteProtectedFile(
        directory / "unsafe.dat", record));

    BOOST_REQUIRE_EQUAL(chmod(directory.c_str(), 0700), 0);

    // Reject a symbolic-link parent directory.
    const auto alias = m_path_root / "portable-alias";

    BOOST_REQUIRE_EQUAL(
        symlink(directory.c_str(), alias.c_str()), 0);

    BOOST_CHECK(!read(alias / "seed.dat"));
    BOOST_CHECK(!WriteProtectedFile(
        alias / "new.dat", record));

    // Failed operations must preserve the original record.
    const auto final_record = read(path);

    BOOST_REQUIRE(final_record);
    BOOST_CHECK(*final_record == record);
}

#endif


BOOST_AUTO_TEST_CASE(private_key_reference_and_rejections)
{
    using namespace wallet::pqportable;

    PrivateKeyMetadata metadata;
    SecureBytes seed(SEED_SIZE);

    for (std::size_t i = 0; i < SEED_SIZE; ++i) {
        metadata.genesis[i] =
            static_cast<unsigned char>(i);

        metadata.commitment[i] =
            static_cast<unsigned char>(i + 32);

        seed[i] =
            static_cast<unsigned char>(i + 64);
    }

    const std::array<unsigned char, PRIVATE_KEY_RECORD_SIZE>
        expected{
        0x4d, 0x43, 0x41, 0x50, 0x51, 0x4b, 0x45, 0x59, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13,
        0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x01, 0x00, 0x00, 0x00,
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
        0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
        0x58, 0x07, 0x0d, 0x50, 0xbc, 0x12, 0x7e, 0xdd, 0x82, 0xf3, 0x5b, 0x44, 0x89, 0x44, 0x24, 0xd1,
        0x96, 0x79, 0x7e, 0xfe, 0x33, 0x89, 0x4a, 0x65, 0xf9, 0x8f, 0x2d, 0x57, 0xde, 0xe8, 0x38, 0x42,
        0x50, 0x6c, 0x03, 0xee, 0x2a, 0x67, 0x61, 0x1b, 0x09, 0xa7, 0x3b, 0x5f, 0xbe, 0x45, 0xfe, 0x73
    };

    const auto record = EncodePrivateKey(
        metadata,
        std::span<const unsigned char>{seed}.first<SEED_SIZE>());

    BOOST_REQUIRE_EQUAL(record.size(), PRIVATE_KEY_RECORD_SIZE);

    BOOST_CHECK_EQUAL_COLLECTIONS(
        record.begin(), record.end(),
        expected.begin(), expected.end());

    const auto decoded =
        DecodePrivateKey(record, metadata.genesis);

    BOOST_REQUIRE(decoded);
    BOOST_CHECK(decoded->metadata == metadata);
    BOOST_CHECK(decoded->seed == seed);

    // Reject every single-bit corruption of the entire record.
    for (std::size_t byte = 0; byte < record.size(); ++byte) {
        for (unsigned int bit = 0; bit < 8; ++bit) {
            auto corrupted = record;

            corrupted[byte] ^= static_cast<unsigned char>(1U << bit);

            BOOST_CHECK(!DecodePrivateKey(
                corrupted, metadata.genesis));
        }
    }

    // Reject every shorter record.
    for (std::size_t length = 0; length < record.size(); ++length) {
        BOOST_CHECK(!DecodePrivateKey(
            std::span<const unsigned char>{record}.first(length),
            metadata.genesis));
    }

    auto oversized = record;
    oversized.push_back(0);

    BOOST_CHECK(!DecodePrivateKey(
        oversized, metadata.genesis));

    auto wrong_network = metadata.genesis;
    wrong_network[0] ^= 1;

    BOOST_CHECK(!DecodePrivateKey(record, wrong_network));

    // The master-seed and individual-key formats are distinct.
    BOOST_CHECK(!DecodeSeed(record, metadata.genesis));

    SeedMetadata seed_metadata;
    seed_metadata.genesis = metadata.genesis;

    const auto master_record = EncodeSeed(
        seed_metadata,
        std::span<const unsigned char>{seed}.first<SEED_SIZE>());

    BOOST_CHECK(!DecodePrivateKey(
        master_record, metadata.genesis));
}

BOOST_AUTO_TEST_SUITE_END()

} // namespace wallet
