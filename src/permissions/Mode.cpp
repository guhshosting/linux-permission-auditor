// SPDX-License-Identifier: MIT
#include "lpa/Mode.hpp"

#include <array>
#include <cstdio>

namespace lpa {

std::string toOctalString(mode_t m) {
  unsigned int bits = permissionBits(m);
  char buf[8];
  std::snprintf(buf, sizeof(buf), "%04o", bits);
  return std::string(buf);
}

namespace {
char typeChar(FileType type) {
  switch (type) {
  case FileType::Directory:
    return 'd';
  case FileType::Symlink:
    return 'l';
  case FileType::CharDevice:
    return 'c';
  case FileType::BlockDevice:
    return 'b';
  case FileType::Fifo:
    return 'p';
  case FileType::Socket:
    return 's';
  case FileType::Regular:
  case FileType::Unknown:
  default:
    return '-';
  }
}
} // namespace

std::string toSymbolicString(mode_t m, FileType type) {
  std::string out(10, '-');
  out[0] = typeChar(type);

  out[1] = ownerRead(m) ? 'r' : '-';
  out[2] = ownerWrite(m) ? 'w' : '-';
  if (hasSuid(m)) {
    out[3] = ownerExec(m) ? 's' : 'S';
  } else {
    out[3] = ownerExec(m) ? 'x' : '-';
  }

  out[4] = groupRead(m) ? 'r' : '-';
  out[5] = groupWrite(m) ? 'w' : '-';
  if (hasSgid(m)) {
    out[6] = groupExec(m) ? 's' : 'S';
  } else {
    out[6] = groupExec(m) ? 'x' : '-';
  }

  out[7] = otherRead(m) ? 'r' : '-';
  out[8] = otherWrite(m) ? 'w' : '-';
  if (hasSticky(m)) {
    out[9] = otherExec(m) ? 't' : 'T';
  } else {
    out[9] = otherExec(m) ? 'x' : '-';
  }

  return out;
}

} // namespace lpa
