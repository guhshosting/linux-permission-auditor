// SPDX-License-Identifier: MIT
// Pure functions for interpreting and formatting POSIX permission bits.
// No filesystem I/O happens here -- this module only understands mode_t
// values that have already been collected elsewhere (see Scanner).
#pragma once

#include <sys/stat.h>

#include <string>

#include "lpa/FileType.hpp"

namespace lpa {

// --- Bit predicates -------------------------------------------------------
inline bool hasSuid(mode_t m) { return (m & S_ISUID) != 0; }
inline bool hasSgid(mode_t m) { return (m & S_ISGID) != 0; }
inline bool hasSticky(mode_t m) { return (m & S_ISVTX) != 0; }

inline bool ownerRead(mode_t m) { return (m & S_IRUSR) != 0; }
inline bool ownerWrite(mode_t m) { return (m & S_IWUSR) != 0; }
inline bool ownerExec(mode_t m) { return (m & S_IXUSR) != 0; }
inline bool groupRead(mode_t m) { return (m & S_IRGRP) != 0; }
inline bool groupWrite(mode_t m) { return (m & S_IWGRP) != 0; }
inline bool groupExec(mode_t m) { return (m & S_IXGRP) != 0; }
inline bool otherRead(mode_t m) { return (m & S_IROTH) != 0; }
inline bool otherWrite(mode_t m) { return (m & S_IWOTH) != 0; }
inline bool otherExec(mode_t m) { return (m & S_IXOTH) != 0; }

inline bool isWorldWritable(mode_t m) { return otherWrite(m); }
inline bool isGroupWritable(mode_t m) { return groupWrite(m); }
inline bool isAnyExecutable(mode_t m) {
  return ownerExec(m) || groupExec(m) || otherExec(m);
}

// Numeric permission bits only (no file-type bits), e.g. 0755, 4755, 1777.
inline unsigned int permissionBits(mode_t m) {
  return static_cast<unsigned int>(m & (S_ISUID | S_ISGID | S_ISVTX |
                                         S_IRWXU | S_IRWXG | S_IRWXO));
}

// Renders the numeric mode as a zero-padded 4-digit octal string, e.g.
// "0644", "4755", "1777". Always emits the leading special-bits digit even
// when it is zero, matching conventional `stat`/`ls` style expectations.
std::string toOctalString(mode_t m);

// Renders the classic ls(1) style symbolic mode, e.g. "-rwxr-xr-x",
// "drwxrwxrwt", "-rwsr-xr-x". The first character reflects the file type.
std::string toSymbolicString(mode_t m, FileType type);

} // namespace lpa
