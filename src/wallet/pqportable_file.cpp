// Copyright (c) 2026 The Mercatura Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/pqportable_file.h>

#include <random.h>
#include <util/translation.h>

#include <array>
#include <cerrno>
#include <string>
#include <utility>

#ifndef WIN32
#include <fcntl.h>
#include <sys/stat.h>
#ifdef __APPLE__
#include <sys/acl.h>
#endif
#include <unistd.h>
#endif

#ifndef WIN32

namespace wallet::pqportable {
namespace {

util::Error FileError(const char* message)
{
    return util::Error{Untranslated(message)};
}

#ifndef WIN32

struct FileDescriptor {
    int fd{-1};

    explicit FileDescriptor(int value) : fd(value) {}
    FileDescriptor(const FileDescriptor&) = delete;
    FileDescriptor& operator=(const FileDescriptor&) = delete;

    ~FileDescriptor()
    {
        if (fd >= 0) close(fd);
    }
};

// On macOS, extended ACLs can grant access beyond mode bits.
// Reject any extended ACL and unexpected retrieval failures.
bool NoExtendedACL(int fd)
{
#ifdef __APPLE__
    errno = 0;
    acl_t acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED);
    const int error = errno;

    if (acl != nullptr) {
        acl_free(acl);
        return false;
    }

    // Darwin reports ENOENT when an existing object has no ACL.
    struct stat st{};
    return error == ENOENT && fstat(fd, &st) == 0;
#else
    return true;
#endif
}

bool SafeDirectory(int fd)
{
    struct stat st{};
    return fstat(fd, &st) == 0 &&
        S_ISDIR(st.st_mode) &&
        st.st_uid == geteuid() &&
        (st.st_mode & 07777) == 0700 &&
        NoExtendedACL(fd);
}

bool SafeFile(int fd, const struct stat& st)
{
    return S_ISREG(st.st_mode) &&
        st.st_uid == geteuid() &&
        (st.st_mode & 07777) == 0600 &&
        st.st_nlink == 1 &&
        NoExtendedACL(fd);
}

std::string TemporaryName()
{
    std::array<unsigned char, 16> random{};
    GetStrongRandBytes(random);

    constexpr char hex[]{"0123456789abcdef"};

    std::string name{".mca-portable-"};

    for (const auto byte : random) {
        name += hex[byte >> 4];
        name += hex[byte & 15];
    }

    return name;
}

bool WriteAll(int fd, std::span<const unsigned char> record)
{
    size_t position{0};

    while (position < record.size()) {
        const auto count = write(
            fd,
            record.data() + position,
            record.size() - position);

        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return false;

        position += static_cast<size_t>(count);
    }

    return true;
}

bool ReadAll(int fd, std::span<unsigned char> record)
{
    size_t position{0};

    while (position < record.size()) {
        const auto count = read(
            fd,
            record.data() + position,
            record.size() - position);

        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return false;

        position += static_cast<size_t>(count);
    }

    return true;
}

#endif

} // namespace

util::Result<void> WriteProtectedFile(
    const fs::path& path,
    std::span<const unsigned char> record)
{
#ifdef WIN32
    return FileError(
        "Windows protected portable file storage is not yet qualified.");
#else
    if (record.empty()) {
        return FileError("Cannot export an empty portable record.");
    }

    auto parent = path.parent_path();
    if (parent.empty()) parent = ".";

    const auto name = fs::PathToString(path.filename());

    if (name.empty() || name == "." || name == ".." ||
        name.find('\0') != std::string::npos ||
        fs::PathToString(parent).find('\0') != std::string::npos) {
        return FileError("Invalid portable file path.");
    }

    // Create a missing export directory with private permissions.
    // Never change permissions on an existing directory.
    if (mkdir(parent.c_str(), 0700) != 0 && errno != EEXIST) {
        return FileError(
            "Cannot create protected portable export directory.");
    }

    FileDescriptor directory{
        open(parent.c_str(),
             O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};

    if (directory.fd < 0 || !SafeDirectory(directory.fd)) {
        return FileError(
            "Portable file directory must be owned by this user "
            "with permissions 0700, no extended ACL, "
            "and must not be a symbolic link.");
    }

    const auto temporary = TemporaryName();

    FileDescriptor output{
        openat(directory.fd, temporary.c_str(),
               O_WRONLY | O_CREAT | O_EXCL |
               O_CLOEXEC | O_NOFOLLOW, 0600)};

    if (output.fd < 0) {
        return FileError("Cannot exclusively create portable temporary file.");
    }

    const auto fail = [&](const char* message) -> util::Result<void> {
        if (unlinkat(directory.fd, temporary.c_str(), 0) != 0) {
            return FileError(
                "Portable export failed and temporary cleanup failed. "
                "Inspect the protected directory before retrying.");
        }

        return FileError(message);
    };

    struct stat st{};

    if (fchmod(output.fd, 0600) != 0 ||
        fstat(output.fd, &st) != 0 ||
        !SafeFile(output.fd, st)) {
        return fail("Unsafe portable temporary file.");
    }

    if (!WriteAll(output.fd, record) || fsync(output.fd) != 0) {
        return fail("Cannot write or sync portable secret file.");
    }

    // Atomic publication without replacing an existing destination.
    if (linkat(directory.fd, temporary.c_str(),
               directory.fd, name.c_str(), 0) != 0) {
        return fail(
            "Cannot publish portable file. "
            "Existing destinations are never overwritten.");
    }

    // Never remove a successfully published backup on subsequent failure.
    if (unlinkat(directory.fd, temporary.c_str(), 0) != 0) {
        return FileError(
            "Portable file was published but temporary cleanup failed. "
            "Inspect the protected directory before retrying.");
    }

    if (fsync(directory.fd) != 0) {
        return FileError(
            "Portable file was published but directory durability "
            "was not confirmed. Inspect the destination before retrying.");
    }

    return {};
#endif
}

template<typename Buffer>
static util::Result<Buffer> ReadProtectedFileImpl(
    const fs::path& path,
    std::size_t minimum_size,
    std::size_t maximum_size)
{
#ifdef WIN32
    return FileError(
        "Windows protected portable file storage is not yet qualified.");
#else
    if (minimum_size == 0 || minimum_size > maximum_size) {
        return FileError("Invalid portable record size bounds.");
    }

    auto parent = path.parent_path();
    if (parent.empty()) parent = ".";

    const auto name = fs::PathToString(path.filename());

    if (name.empty() || name == "." || name == ".." ||
        name.find('\0') != std::string::npos ||
        fs::PathToString(parent).find('\0') != std::string::npos) {
        return FileError("Invalid portable file path.");
    }

    FileDescriptor directory{
        open(parent.c_str(),
             O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};

    if (directory.fd < 0 || !SafeDirectory(directory.fd)) {
        return FileError("Unsafe portable file directory.");
    }

    FileDescriptor input{
        openat(directory.fd, name.c_str(),
               O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};

    struct stat st{};

    if (input.fd < 0 ||
        fstat(input.fd, &st) != 0 ||
        !SafeFile(input.fd, st) ||
        st.st_size < 0 ||
        static_cast<uintmax_t>(st.st_size) < minimum_size ||
        static_cast<uintmax_t>(st.st_size) > maximum_size) {
        return FileError(
            "Invalid portable file size, ownership, permissions or type.");
    }

    Buffer record(static_cast<size_t>(st.st_size));

    if (!ReadAll(input.fd, record)) {
        return FileError("Cannot read complete portable record.");
    }

    // Reject trailing data without copying it into ordinary memory.
    SecureBytes extra(1);

    ssize_t count;
    do {
        count = read(input.fd, extra.data(), extra.size());
    } while (count < 0 && errno == EINTR);

    if (count != 0) {
        return FileError("Portable record has trailing data or read errors.");
    }

    struct stat after{};

    if (fstat(input.fd, &after) != 0 ||
        !SafeFile(input.fd, after) ||
        after.st_size != st.st_size) {
        return FileError("Portable file changed during reading.");
    }

    return record;
#endif
}


util::Result<SecureBytes> ReadProtectedFile(
    const fs::path& path,
    std::size_t minimum_size,
    std::size_t maximum_size)
{
    return ReadProtectedFileImpl<SecureBytes>(
        path, minimum_size, maximum_size);
}

util::Result<std::vector<unsigned char>>
ReadProtectedMetadataFile(
    const fs::path& path,
    std::size_t minimum_size,
    std::size_t maximum_size)
{
    return ReadProtectedFileImpl<std::vector<unsigned char>>(
        path, minimum_size, maximum_size);
}

} // namespace wallet::pqportable

#endif // WIN32
