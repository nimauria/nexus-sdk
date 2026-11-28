#pragma once
// Small filesystem helpers shared by the trust store, downloads and plans.
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace nexus {

/// Reads a whole file, refusing files larger than `max_bytes`.
/// nullopt when the file does not exist; throws Error(io_error / too_large).
std::optional<std::string> read_file(const std::filesystem::path &path, std::uint64_t max_bytes);

/// Writes `bytes` to a uniquely named temporary file next to `path`, flushes
/// it to disk (fsync / _commit) and renames it over `path`. Readers observe
/// either the old or the new content, never a torn file. Throws Error(io_error).
void write_file_atomic(const std::filesystem::path &path, std::string_view bytes);

/// Like write_file_atomic, for secrets (installation token, installation and
/// device keys, leases): the file is created readable and writable by the
/// current user only, before any byte is written. POSIX: mode 0600.
/// Windows: a protected DACL granting full control to the current user and
/// SYSTEM only (no inherited entries). This is file-permission protection
/// only, not encryption at rest (no DPAPI / keyring). Throws Error(io_error).
void write_private_file_atomic(const std::filesystem::path &path, std::string_view bytes);

} // namespace nexus
