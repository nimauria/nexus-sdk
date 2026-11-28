// Errors, time, transport helpers and file I/O.
#include "nexus/error.hpp"
#include "nexus/io.hpp"
#include "nexus/time.hpp"
#include "nexus/transport.hpp"
#include <chrono>
#include <cstdio>
#include <fstream>
#include <random>
#include <system_error>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <fcntl.h>
#include <io.h>
#if defined(_MSC_VER)
#pragma comment(lib, "advapi32.lib")
#endif
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace nexus {

const char *to_string(ErrorCode code) noexcept {
  switch (code) {
  case ErrorCode::malformed: return "malformed";
  case ErrorCode::bad_signature: return "bad_signature";
  case ErrorCode::version_mismatch: return "version_mismatch";
  case ErrorCode::rollback: return "rollback";
  case ErrorCode::expired: return "expired";
  case ErrorCode::hash_mismatch: return "hash_mismatch";
  case ErrorCode::length_mismatch: return "length_mismatch";
  case ErrorCode::too_large: return "too_large";
  case ErrorCode::unavailable: return "unavailable";
  case ErrorCode::not_found: return "not_found";
  case ErrorCode::network: return "network";
  case ErrorCode::server_unavailable: return "server_unavailable";
  case ErrorCode::unsupported_protocol: return "unsupported_protocol";
  case ErrorCode::unauthorized: return "unauthorized";
  case ErrorCode::http_error: return "http_error";
  case ErrorCode::offer_mismatch: return "offer_mismatch";
  case ErrorCode::downgrade: return "downgrade";
  case ErrorCode::io_error: return "io_error";
  case ErrorCode::cancelled: return "cancelled";
  case ErrorCode::invalid_argument: return "invalid_argument";
  case ErrorCode::response_signature_invalid: return "response_signature_invalid";
  case ErrorCode::endpoint_not_allowed: return "endpoint_not_allowed";
  case ErrorCode::api_keys_unavailable: return "api_keys_unavailable";
  case ErrorCode::installation_key_missing: return "installation_key_missing";
  case ErrorCode::not_registered: return "not_registered";
  case ErrorCode::licensing_keys_unavailable: return "licensing_keys_unavailable";
  case ErrorCode::lease_invalid: return "lease_invalid";
  }
  return "unknown";
}

// ---------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------

UnixSeconds system_now() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

namespace {
// Howard Hinnant's days_from_civil (public domain).
std::int64_t days_from_civil(std::int64_t y, unsigned m, unsigned d) {
  y -= m <= 2;
  const std::int64_t era = (y >= 0 ? y : y - 399) / 400;
  const auto yoe = static_cast<unsigned>(y - era * 400);
  const unsigned doy = (153 * (m + (m > 2 ? static_cast<unsigned>(-3) : 9u)) + 2) / 5 + d - 1;
  const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return era * 146097 + static_cast<std::int64_t>(doe) - 719468;
}

void civil_from_days(std::int64_t z, std::int64_t &y, unsigned &m, unsigned &d) {
  z += 719468;
  const std::int64_t era = (z >= 0 ? z : z - 146096) / 146097;
  const auto doe = static_cast<unsigned>(z - era * 146097);
  const unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  y = static_cast<std::int64_t>(yoe) + era * 400;
  const unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  const unsigned mp = (5 * doy + 2) / 153;
  d = doy - (153 * mp + 2) / 5 + 1;
  m = mp < 10 ? mp + 3 : mp - 9;
  y += m <= 2;
}

bool digits(std::string_view text, std::size_t at, std::size_t count, unsigned &out) {
  out = 0;
  for (std::size_t i = 0; i < count; ++i) {
    const char c = text[at + i];
    if (c < '0' || c > '9')
      return false;
    out = out * 10 + static_cast<unsigned>(c - '0');
  }
  return true;
}
} // namespace

std::optional<UnixSeconds> parse_utc(std::string_view text, bool allow_fraction) {
  // YYYY-MM-DDTHH:MM:SS[.fff]Z
  if (text.size() < 20 || text[4] != '-' || text[7] != '-' || text[10] != 'T' ||
      text[13] != ':' || text[16] != ':' || text.back() != 'Z')
    return std::nullopt;
  if (text.size() != 20) {
    if (!allow_fraction || text[19] != '.' || text.size() < 22 || text.size() > 30)
      return std::nullopt;
    for (std::size_t i = 20; i + 1 < text.size(); ++i)
      if (text[i] < '0' || text[i] > '9')
        return std::nullopt;
  }
  unsigned year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0;
  if (!digits(text, 0, 4, year) || !digits(text, 5, 2, month) || !digits(text, 8, 2, day) ||
      !digits(text, 11, 2, hour) || !digits(text, 14, 2, minute) || !digits(text, 17, 2, second))
    return std::nullopt;
  static constexpr unsigned month_days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
  const bool leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
  if (month < 1 || month > 12 || day < 1 ||
      day > month_days[month - 1] + ((month == 2 && leap) ? 1u : 0u) || hour > 23 ||
      minute > 59 || second > 59)
    return std::nullopt;
  return days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second;
}

std::string format_utc(UnixSeconds seconds) {
  std::int64_t days = seconds / 86400;
  std::int64_t rest = seconds % 86400;
  if (rest < 0) {
    rest += 86400;
    days -= 1;
  }
  std::int64_t y = 0;
  unsigned m = 0, d = 0;
  civil_from_days(days, y, m, d);
  // Sized for the widest possible values (gcc -Wformat-truncation).
  char buffer[96];
  std::snprintf(buffer, sizeof buffer, "%04lld-%02u-%02uT%02lld:%02lld:%02lldZ",
                static_cast<long long>(y), m, d, static_cast<long long>(rest / 3600),
                static_cast<long long>((rest % 3600) / 60), static_cast<long long>(rest % 60));
  return buffer;
}

// ---------------------------------------------------------------------------
// Transport helpers
// ---------------------------------------------------------------------------

std::string find_header(const HttpHeaders &headers, std::string_view name) {
  const auto lower = [](char c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
  };
  for (const auto &[key, value] : headers) {
    if (key.size() != name.size())
      continue;
    bool same = true;
    for (std::size_t i = 0; i < key.size() && same; ++i)
      same = lower(key[i]) == lower(name[i]);
    if (same)
      return value;
  }
  return {};
}

// ---------------------------------------------------------------------------
// File I/O
// ---------------------------------------------------------------------------

std::optional<std::string> read_file(const std::filesystem::path &path, std::uint64_t max_bytes) {
  std::error_code ec;
  if (!std::filesystem::exists(path, ec))
    return std::nullopt;
  std::ifstream stream(path, std::ios::binary);
  if (!stream)
    throw Error(ErrorCode::io_error, "Cannot open " + path.u8string());
  std::string data;
  char buffer[64 * 1024];
  while (stream) {
    stream.read(buffer, sizeof buffer);
    const auto got = static_cast<std::size_t>(stream.gcount());
    if (data.size() + got > max_bytes)
      throw Error(ErrorCode::too_large, "File is larger than allowed: " + path.u8string());
    data.append(buffer, got);
  }
  if (!stream.eof())
    throw Error(ErrorCode::io_error, "Cannot read " + path.u8string());
  return data;
}

namespace {
std::string random_suffix() {
  std::random_device device;
  std::uniform_int_distribution<unsigned> dist(0, 0xffff);
  char buffer[40];
  std::snprintf(buffer, sizeof buffer, "%04x%04x%04x", dist(device), dist(device), dist(device));
  return buffer;
}

std::FILE *open_for_write(const std::filesystem::path &path) {
#ifdef _WIN32
  std::FILE *file = nullptr;
  if (_wfopen_s(&file, path.c_str(), L"wb") != 0)
    return nullptr;
  return file;
#else
  return std::fopen(path.c_str(), "wb");
#endif
}

bool flush_to_disk(std::FILE *file) {
  if (std::fflush(file) != 0)
    return false;
#ifdef _WIN32
  return _commit(_fileno(file)) == 0;
#else
  return ::fsync(fileno(file)) == 0;
#endif
}

void sync_directory([[maybe_unused]] const std::filesystem::path &directory) {
#ifndef _WIN32
  const int fd = ::open(directory.c_str(), O_RDONLY);
  if (fd >= 0) {
    (void)::fsync(fd);
    ::close(fd);
  }
#endif
}

/// Creates `path` (which must not exist) for writing, owner-only when `secret`.
std::FILE *create_for_write(const std::filesystem::path &path, bool secret) {
  if (!secret)
    return open_for_write(path);
#ifdef _WIN32
  // A protected DACL: full control for the current user and SYSTEM, nothing inherited.
  HANDLE token = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
    return nullptr;
  DWORD size = 0;
  GetTokenInformation(token, TokenUser, nullptr, 0, &size);
  std::vector<unsigned char> user(size);
  const BOOL have_user =
      size > 0 && GetTokenInformation(token, TokenUser, user.data(), size, &size);
  CloseHandle(token);
  if (!have_user)
    return nullptr;
  PSID user_sid = reinterpret_cast<TOKEN_USER *>(user.data())->User.Sid;
  std::vector<unsigned char> system(SECURITY_MAX_SID_SIZE);
  DWORD system_size = static_cast<DWORD>(system.size());
  if (!CreateWellKnownSid(WinLocalSystemSid, nullptr, system.data(), &system_size))
    return nullptr;
  PSID system_sid = system.data();
  const DWORD acl_size = static_cast<DWORD>(sizeof(ACL) + 2 * sizeof(ACCESS_ALLOWED_ACE) +
                                            GetLengthSid(user_sid) + GetLengthSid(system_sid));
  std::vector<unsigned char> acl_bytes(acl_size);
  auto *acl = reinterpret_cast<PACL>(acl_bytes.data());
  SECURITY_DESCRIPTOR descriptor;
  if (!InitializeAcl(acl, acl_size, ACL_REVISION) ||
      !AddAccessAllowedAce(acl, ACL_REVISION, FILE_ALL_ACCESS, user_sid) ||
      !AddAccessAllowedAce(acl, ACL_REVISION, FILE_ALL_ACCESS, system_sid) ||
      !InitializeSecurityDescriptor(&descriptor, SECURITY_DESCRIPTOR_REVISION) ||
      !SetSecurityDescriptorDacl(&descriptor, TRUE, acl, FALSE) ||
      !SetSecurityDescriptorControl(&descriptor, SE_DACL_PROTECTED, SE_DACL_PROTECTED))
    return nullptr;
  SECURITY_ATTRIBUTES attributes{};
  attributes.nLength = sizeof attributes;
  attributes.lpSecurityDescriptor = &descriptor;
  attributes.bInheritHandle = FALSE;
  HANDLE handle = CreateFileW(path.c_str(), GENERIC_WRITE, 0, &attributes, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
  if (handle == INVALID_HANDLE_VALUE)
    return nullptr;
  const int fd = _open_osfhandle(reinterpret_cast<intptr_t>(handle), _O_WRONLY | _O_BINARY);
  if (fd < 0) {
    CloseHandle(handle);
    return nullptr;
  }
  std::FILE *file = _fdopen(fd, "wb");
  if (!file)
    _close(fd);
  return file;
#else
  const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (fd < 0)
    return nullptr;
  (void)::fchmod(fd, 0600); // independent of the umask
  std::FILE *file = ::fdopen(fd, "wb");
  if (!file)
    ::close(fd);
  return file;
#endif
}

void write_atomic(const std::filesystem::path &path, std::string_view bytes, bool secret) {
  const auto directory = path.parent_path();
  std::error_code ec;
  if (!directory.empty())
    std::filesystem::create_directories(directory, ec);
  auto temporary = path;
  temporary += ".tmp-" + random_suffix();
  std::FILE *file = create_for_write(temporary, secret);
  if (!file)
    throw Error(ErrorCode::io_error, "Cannot create " + temporary.u8string());
  const bool written = std::fwrite(bytes.data(), 1, bytes.size(), file) == bytes.size();
  const bool synced = written && flush_to_disk(file);
  const bool closed = std::fclose(file) == 0;
  if (!written || !synced || !closed) {
    std::filesystem::remove(temporary, ec);
    throw Error(ErrorCode::io_error, "Cannot write " + temporary.u8string());
  }
  // std::filesystem::rename replaces an existing destination atomically on
  // POSIX (rename(2)) and Windows (MoveFileExW with MOVEFILE_REPLACE_EXISTING);
  // the new file keeps its own permissions.
  std::filesystem::rename(temporary, path, ec);
  if (ec) {
    std::error_code ignored;
    std::filesystem::remove(temporary, ignored);
    throw Error(ErrorCode::io_error, "Cannot replace " + path.u8string() + ": " + ec.message());
  }
  sync_directory(directory.empty() ? std::filesystem::path(".") : directory);
}
} // namespace

void write_file_atomic(const std::filesystem::path &path, std::string_view bytes) {
  write_atomic(path, bytes, false);
}

void write_private_file_atomic(const std::filesystem::path &path, std::string_view bytes) {
  write_atomic(path, bytes, true);
}

} // namespace nexus
