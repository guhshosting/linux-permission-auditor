// SPDX-License-Identifier: MIT
#pragma once

#include <sys/stat.h>

#include <string>

namespace lpa {

enum class FileType {
  Regular,
  Directory,
  Symlink,
  CharDevice,
  BlockDevice,
  Fifo,
  Socket,
  Unknown
};

inline FileType fileTypeFromMode(mode_t mode) {
  switch (mode & S_IFMT) {
  case S_IFREG:
    return FileType::Regular;
  case S_IFDIR:
    return FileType::Directory;
  case S_IFLNK:
    return FileType::Symlink;
  case S_IFCHR:
    return FileType::CharDevice;
  case S_IFBLK:
    return FileType::BlockDevice;
  case S_IFIFO:
    return FileType::Fifo;
  case S_IFSOCK:
    return FileType::Socket;
  default:
    return FileType::Unknown;
  }
}

inline std::string fileTypeName(FileType t) {
  switch (t) {
  case FileType::Regular:
    return "file";
  case FileType::Directory:
    return "directory";
  case FileType::Symlink:
    return "symlink";
  case FileType::CharDevice:
    return "char-device";
  case FileType::BlockDevice:
    return "block-device";
  case FileType::Fifo:
    return "fifo";
  case FileType::Socket:
    return "socket";
  default:
    return "unknown";
  }
}

} // namespace lpa
