// Copyright (c) 2026 The Mercatura Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <aclapi.h>

#include <wallet/pqportable_file.h>

#include <random.h>
#include <util/translation.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace wallet::pqportable {
namespace {

util::Error FileError(const char* message)
{
    return util::Error{Untranslated(message)};
}

struct Handle {
    HANDLE value{INVALID_HANDLE_VALUE};

    Handle() = default;
    explicit Handle(HANDLE h) : value(h) {}

    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;

    Handle(Handle&& other) noexcept
        : value(std::exchange(
            other.value, INVALID_HANDLE_VALUE)) {}

    bool valid() const
    {
        return value != INVALID_HANDLE_VALUE &&
               value != nullptr;
    }

    ~Handle()
    {
        if (valid()) CloseHandle(value);
    }
};

struct SecurityDescriptorGuard {
    PSECURITY_DESCRIPTOR value{nullptr};

    ~SecurityDescriptorGuard()
    {
        if (value) LocalFree(value);
    }
};

struct ProtectedPath {
    std::wstring full;
    std::wstring parent;
    std::vector<Handle> directories;
    std::vector<unsigned char> token_user;

    PSID Owner() const
    {
        return reinterpret_cast<const TOKEN_USER*>(
            token_user.data())->User.Sid;
    }
};

bool LoadCurrentUser(ProtectedPath& path)
{
    Handle token;

    if (!OpenProcessToken(
            GetCurrentProcess(), TOKEN_QUERY, &token.value)) {
        return false;
    }

    DWORD size{0};

    GetTokenInformation(
        token.value, TokenUser, nullptr, 0, &size);

    if (size == 0) return false;

    path.token_user.resize(size);

    return GetTokenInformation(
        token.value, TokenUser,
        path.token_user.data(), size, &size) &&
        IsValidSid(path.Owner());
}

bool TrustedDirectorySid(PSID sid, PSID owner)
{
    if (EqualSid(sid, owner)) return true;

    alignas(DWORD) std::array<unsigned char,
        SECURITY_MAX_SID_SIZE> trusted{};

    DWORD size = static_cast<DWORD>(trusted.size());

    if (CreateWellKnownSid(
            WinLocalSystemSid, nullptr,
            trusted.data(), &size) &&
        EqualSid(sid, trusted.data())) {
        return true;
    }

    size = static_cast<DWORD>(trusted.size());

    return CreateWellKnownSid(
        WinBuiltinAdministratorsSid, nullptr,
        trusted.data(), &size) &&
        EqualSid(sid, trusted.data());
}

bool SafeAccessControl(
    HANDLE handle, PSID owner, bool directory)
{
    PSID actual_owner{nullptr};
    PACL dacl{nullptr};
    SecurityDescriptorGuard descriptor;

    if (GetSecurityInfo(
            handle, SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION |
            DACL_SECURITY_INFORMATION,
            &actual_owner, nullptr, &dacl, nullptr,
            &descriptor.value) != ERROR_SUCCESS) {
        return false;
    }

    if (!actual_owner ||
        !EqualSid(actual_owner, owner) ||
        !dacl || !IsValidAcl(dacl)) {
        return false;
    }

    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision{0};

    if (!GetSecurityDescriptorControl(
            descriptor.value, &control, &revision)) {
        return false;
    }

    if (!directory &&
        !(control & SE_DACL_PROTECTED)) {
        return false;
    }

    bool owner_access{false};

    for (DWORD i = 0; i < dacl->AceCount; ++i) {
        void* entry{nullptr};

        if (!GetAce(dacl, i, &entry)) return false;

        const auto* header =
            static_cast<const ACE_HEADER*>(entry);

        // Reject unexpected or complex ACL entries.
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) {
            return false;
        }

        auto* ace =
            static_cast<ACCESS_ALLOWED_ACE*>(entry);

        PSID sid = &ace->SidStart;

        if (!IsValidSid(sid)) return false;

        if (EqualSid(sid, owner)) {
            if (!(header->AceFlags & INHERIT_ONLY_ACE)) {
                owner_access = true;
            }

            if (!directory &&
                (header->AceFlags != 0 ||
                 ace->Mask != FILE_ALL_ACCESS)) {
                return false;
            }

            continue;
        }

        if (!directory ||
            !TrustedDirectorySid(sid, owner)) {
            return false;
        }
    }

    return owner_access &&
        (directory || dacl->AceCount == 1);
}

bool SafeObject(
    HANDLE handle, bool directory,
    BY_HANDLE_FILE_INFORMATION& info)
{
    if (GetFileType(handle) != FILE_TYPE_DISK ||
        !GetFileInformationByHandle(handle, &info)) {
        return false;
    }

    if (info.dwFileAttributes &
        (FILE_ATTRIBUTE_REPARSE_POINT |
         FILE_ATTRIBUTE_DEVICE)) {
        return false;
    }

    const bool is_directory =
        (info.dwFileAttributes &
         FILE_ATTRIBUTE_DIRECTORY) != 0;

    if (is_directory != directory) return false;

    return directory || info.nNumberOfLinks == 1;
}

bool SafeComponent(const std::wstring& name)
{
    if (name.empty() ||
        name == L"." || name == L".." ||
        name.back() == L'.' ||
        name.back() == L' ') {
        return false;
    }

    for (const auto ch : name) {
        if (ch < 32 ||
            ch == L':' || ch == L'<' ||
            ch == L'>' || ch == L'"' ||
            ch == L'|' || ch == L'?' ||
            ch == L'*') {
            return false;
        }
    }

    // Reject DOS device names, including names with extensions.
    auto base = name.substr(0, name.find(L'.'));

    while (!base.empty() && base.back() == L' ') {
        base.pop_back();
    }

    for (auto& ch : base) {
        if (ch >= L'a' && ch <= L'z') {
            ch -= L'a' - L'A';
        }
    }

    if (base == L"CON" || base == L"PRN" ||
        base == L"AUX" || base == L"NUL" ||
        base == L"CONIN$" || base == L"CONOUT$") {
        return false;
    }

    if (base.size() == 4 &&
        (base.substr(0, 3) == L"COM" ||
         base.substr(0, 3) == L"LPT")) {

        const auto digit = base[3];

        if ((digit >= L'0' && digit <= L'9') ||
            digit == L'\u00b9' ||
            digit == L'\u00b2' ||
            digit == L'\u00b3') {
            return false;
        }
    }

    return true;
}

bool PinDirectory(
    ProtectedPath& path,
    const std::wstring& name,
    bool final_parent)
{
    Handle directory{CreateFileW(
        name.c_str(),
        FILE_READ_ATTRIBUTES |
            (final_parent ? READ_CONTROL : 0),
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS |
        FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr)};

    BY_HANDLE_FILE_INFORMATION info{};

    if (!directory.valid() ||
        !SafeObject(directory.value, true, info)) {
        return false;
    }

    if (final_parent &&
        !SafeAccessControl(
            directory.value, path.Owner(), true)) {
        return false;
    }

    // Omit FILE_SHARE_DELETE to pin every directory component.
    path.directories.push_back(std::move(directory));

    return true;
}

bool CreateProtectedDirectory(
    const std::wstring& name, PSID owner)
{
    const DWORD acl_size =
        sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) -
        sizeof(DWORD) + GetLengthSid(owner);

    std::vector<unsigned char> acl_buffer(acl_size);
    auto* acl = reinterpret_cast<PACL>(acl_buffer.data());

    SECURITY_DESCRIPTOR descriptor{};

    if (!InitializeAcl(acl, acl_size, ACL_REVISION) ||
        !AddAccessAllowedAceEx(
            acl, ACL_REVISION,
            OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
            FILE_ALL_ACCESS, owner) ||
        !InitializeSecurityDescriptor(
            &descriptor, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorOwner(
            &descriptor, owner, FALSE) ||
        !SetSecurityDescriptorDacl(
            &descriptor, TRUE, acl, FALSE) ||
        !SetSecurityDescriptorControl(
            &descriptor,
            SE_DACL_PROTECTED, SE_DACL_PROTECTED)) {
        return false;
    }

    SECURITY_ATTRIBUTES attributes{};
    attributes.nLength = sizeof(attributes);
    attributes.lpSecurityDescriptor = &descriptor;
    attributes.bInheritHandle = FALSE;

    if (CreateDirectoryW(name.c_str(), &attributes)) {
        return true;
    }

    return GetLastError() == ERROR_ALREADY_EXISTS;
}

bool PreparePath(
    const fs::path& input, ProtectedPath& path,
    bool create_parent = false)
{
    path.full = input.native();

    std::replace(
        path.full.begin(), path.full.end(),
        L'/', L'\\');

    // Require an ordinary absolute local drive path.
    // UNC, device namespaces, ADS and relative paths are rejected.
    if (path.full.size() < 4 ||
        path.full.size() >= MAX_PATH ||
        path.full.find(L'\0') != std::wstring::npos ||
        path.full[1] != L':' ||
        path.full[2] != L'\\') {
        return false;
    }

    const auto drive = path.full[0];

    if (!((drive >= L'A' && drive <= L'Z') ||
          (drive >= L'a' && drive <= L'z'))) {
        return false;
    }

    const auto root = path.full.substr(0, 3);
    const auto type = GetDriveTypeW(root.c_str());

    if (type != DRIVE_FIXED &&
        type != DRIVE_REMOVABLE) {
        return false;
    }

    DWORD flags{0};

    if (!GetVolumeInformationW(
            root.c_str(), nullptr, 0,
            nullptr, nullptr, &flags, nullptr, 0) ||
        !(flags & FILE_PERSISTENT_ACLS)) {
        return false;
    }

    const auto last = path.full.rfind(L'\\');

    path.parent = last == 2
        ? root : path.full.substr(0, last);

    if (!LoadCurrentUser(path)) return false;

    if (!PinDirectory(path, root, last == 2)) {
        return false;
    }

    size_t start{3};

    while (start < path.full.size()) {
        const auto end = path.full.find(L'\\', start);

        const auto component =
            path.full.substr(start, end - start);

        if (!SafeComponent(component)) return false;

        if (end == std::wstring::npos) {
            return true;
        }

        const auto directory = path.full.substr(0, end);

        if (create_parent && end == last) {
            // Validate the filename before creating its directory.
            if (!SafeComponent(path.full.substr(end + 1)) ||
                !CreateProtectedDirectory(directory, path.Owner())) {
                return false;
            }
        }

        if (!PinDirectory(path, directory, end == last)) {
            return false;
        }

        start = end + 1;
    }

    return false;
}

std::wstring TemporaryName()
{
    std::array<unsigned char, 16> random{};
    GetStrongRandBytes(random);

    constexpr wchar_t hex[]{L"0123456789abcdef"};

    std::wstring name{L".mca-portable-"};

    for (const auto byte : random) {
        name += hex[byte >> 4];
        name += hex[byte & 15];
    }

    return name;
}

bool WriteAll(
    HANDLE file, std::span<const unsigned char> record)
{
    size_t position{0};

    while (position < record.size()) {
        const DWORD chunk = static_cast<DWORD>(
            std::min<size_t>(
                record.size() - position, 1048576));

        DWORD written{0};

        if (!WriteFile(
                file, record.data() + position,
                chunk, &written, nullptr) ||
            written == 0 || written > chunk) {
            return false;
        }

        position += written;
    }

    return true;
}

bool ReadAll(
    HANDLE file, std::span<unsigned char> record)
{
    size_t position{0};

    while (position < record.size()) {
        const DWORD chunk = static_cast<DWORD>(
            std::min<size_t>(
                record.size() - position, 1048576));

        DWORD count{0};

        if (!ReadFile(
                file, record.data() + position,
                chunk, &count, nullptr) ||
            count == 0 || count > chunk) {
            return false;
        }

        position += count;
    }

    return true;
}

bool DeleteTemporary(HANDLE file)
{
    FILE_DISPOSITION_INFO disposition{};
    disposition.DeleteFile = TRUE;

    return SetFileInformationByHandle(
        file, FileDispositionInfo,
        &disposition, sizeof(disposition));
}

} // namespace

util::Result<void> WriteProtectedFile(
    const fs::path& filename,
    std::span<const unsigned char> record)
{
    if (record.empty()) {
        return FileError(
            "Cannot export an empty portable record.");
    }

    ProtectedPath path;

    if (!PreparePath(filename, path, true)) {
        return FileError(
            "Unsafe portable file path or directory ACL. "
            "Use a private absolute local Windows path.");
    }

    // Explicit protected owner-only ACL, established before
    // any secret bytes are written.
    const DWORD acl_size =
        sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) -
        sizeof(DWORD) + GetLengthSid(path.Owner());

    std::vector<unsigned char> acl_buffer(acl_size);

    auto* acl =
        reinterpret_cast<PACL>(acl_buffer.data());

    SECURITY_DESCRIPTOR descriptor{};

    if (!InitializeAcl(
            acl, acl_size, ACL_REVISION) ||
        !AddAccessAllowedAce(
            acl, ACL_REVISION,
            FILE_ALL_ACCESS, path.Owner()) ||
        !InitializeSecurityDescriptor(
            &descriptor, SECURITY_DESCRIPTOR_REVISION) ||
        !SetSecurityDescriptorOwner(
            &descriptor, path.Owner(), FALSE) ||
        !SetSecurityDescriptorDacl(
            &descriptor, TRUE, acl, FALSE) ||
        !SetSecurityDescriptorControl(
            &descriptor,
            SE_DACL_PROTECTED, SE_DACL_PROTECTED)) {
        return FileError(
            "Cannot establish protected portable file ACL.");
    }

    SECURITY_ATTRIBUTES attributes{};
    attributes.nLength = sizeof(attributes);
    attributes.lpSecurityDescriptor = &descriptor;
    attributes.bInheritHandle = FALSE;

    auto temporary = path.parent;

    if (temporary.back() != L'\\') {
        temporary += L'\\';
    }

    temporary += TemporaryName();

    if (temporary.size() >= MAX_PATH) {
        return FileError("Portable file path is too long.");
    }

    // Prepare publication data before creating the secret file.
    const auto name_bytes =
        path.full.size() * sizeof(wchar_t);

    std::vector<unsigned char> rename_buffer(
        sizeof(FILE_RENAME_INFO) + name_bytes);

    auto* rename =
        reinterpret_cast<FILE_RENAME_INFO*>(
            rename_buffer.data());

    rename->ReplaceIfExists = FALSE;
    rename->RootDirectory = nullptr;
    rename->FileNameLength =
        static_cast<DWORD>(name_bytes);

    std::memcpy(
        rename->FileName,
        path.full.data(), name_bytes);

    Handle output{CreateFileW(
        temporary.c_str(),
        GENERIC_READ | GENERIC_WRITE |
        DELETE | READ_CONTROL,
        0,
        &attributes,
        CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL |
        FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr)};

    if (!output.valid()) {
        return FileError(
            "Cannot exclusively create portable temporary file.");
    }

    const auto fail =
        [&](const char* message) -> util::Result<void> {
            if (!DeleteTemporary(output.value)) {
                return FileError(
                    "Portable export failed and temporary "
                    "cleanup failed. Inspect the protected "
                    "directory before retrying.");
            }

            return FileError(message);
        };

    BY_HANDLE_FILE_INFORMATION info{};

    if (!SafeObject(output.value, false, info) ||
        !SafeAccessControl(
            output.value, path.Owner(), false)) {
        return fail("Unsafe portable temporary file.");
    }

    if (!WriteAll(output.value, record) ||
        !FlushFileBuffers(output.value)) {
        return fail(
            "Cannot write or sync portable secret file.");
    }

    // Rename the already-open file without replacing any
    // existing destination.
    if (!SetFileInformationByHandle(
            output.value, FileRenameInfo,
            rename,
            static_cast<DWORD>(rename_buffer.size()))) {
        return fail(
            "Cannot publish portable file. "
            "Existing destinations are never overwritten.");
    }

    // Never delete a successfully published backup.
    if (!FlushFileBuffers(output.value)) {
        return FileError(
            "Portable file was published but final "
            "durability was not confirmed. "
            "Inspect the destination before retrying.");
    }

    return {};
}

template<typename Buffer>
static util::Result<Buffer> ReadProtectedFileImpl(
    const fs::path& filename,
    std::size_t minimum_size,
    std::size_t maximum_size)
{
    if (minimum_size == 0 ||
        minimum_size > maximum_size) {
        return FileError(
            "Invalid portable record size bounds.");
    }

    ProtectedPath path;

    if (!PreparePath(filename, path)) {
        return FileError(
            "Unsafe portable file path or directory ACL.");
    }

    Handle input{CreateFileW(
        path.full.c_str(),
        GENERIC_READ | READ_CONTROL,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr)};

    BY_HANDLE_FILE_INFORMATION info{};
    LARGE_INTEGER size{};

    if (!input.valid() ||
        !SafeObject(input.value, false, info) ||
        !SafeAccessControl(
            input.value, path.Owner(), false) ||
        !GetFileSizeEx(input.value, &size) ||
        size.QuadPart < 0 ||
        static_cast<uint64_t>(size.QuadPart) < minimum_size ||
        static_cast<uint64_t>(size.QuadPart) > maximum_size) {
        return FileError(
            "Invalid portable file size, "
            "ownership, ACL or type.");
    }

    Buffer record(
        static_cast<size_t>(size.QuadPart));

    if (!ReadAll(input.value, record)) {
        return FileError(
            "Cannot read complete portable record.");
    }

    SecureBytes extra(1);
    DWORD count{0};

    if (!ReadFile(
            input.value, extra.data(), 1,
            &count, nullptr) ||
        count != 0) {
        return FileError(
            "Portable record has trailing data or read errors.");
    }

    LARGE_INTEGER after{};

    if (!SafeObject(input.value, false, info) ||
        !SafeAccessControl(
            input.value, path.Owner(), false) ||
        !GetFileSizeEx(input.value, &after) ||
        after.QuadPart != size.QuadPart) {
        return FileError(
            "Portable file changed during reading.");
    }

    return record;
}


util::Result<SecureBytes> ReadProtectedFile(
    const fs::path& filename,
    std::size_t minimum_size,
    std::size_t maximum_size)
{
    return ReadProtectedFileImpl<SecureBytes>(
        filename, minimum_size, maximum_size);
}

util::Result<std::vector<unsigned char>>
ReadProtectedMetadataFile(
    const fs::path& filename,
    std::size_t minimum_size,
    std::size_t maximum_size)
{
    return ReadProtectedFileImpl<std::vector<unsigned char>>(
        filename, minimum_size, maximum_size);
}

} // namespace wallet::pqportable
