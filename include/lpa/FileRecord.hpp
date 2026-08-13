// SPDX-License-Identifier: MIT
// The core data model produced by the scanner and consumed by the analysis
// and output layers. A FileRecord always describes the file/link/directory
// *itself* (lstat semantics) unless explicitly noted otherwise.
#pragma once

#include <sys/stat.h>
#include <sys/types.h>

#include <optional>
#include <string>

#include "lpa/Acl.hpp"
#include "lpa/FileType.hpp"

namespace lpa {

struct FileRecord {
  std::string path;
  FileType type = FileType::Unknown;

  mode_t mode = 0;
  uid_t uid = 0;
  gid_t gid = 0;
  off_t size = 0;
  dev_t dev = 0;
  ino_t ino = 0;
  nlink_t nlink = 0;

  std::optional<std::string> userName;  // nullopt => unresolvable UID
  std::optional<std::string> groupName; // nullopt => unresolvable GID

  bool suid = false;
  bool sgid = false;
  bool sticky = false;

  // Symlink-specific fields (only meaningful when type == Symlink).
  std::optional<std::string> symlinkTarget;
  bool symlinkBroken = false;   // target could not be stat()'d
  bool symlinkIsCycle = false;  // --follow-symlinks detected a loop

  // Whether this directory is a mount point boundary that traversal did
  // not descend into (because --cross-filesystem was not given).
  bool isMountBoundary = false;
  std::optional<std::string> mountFsType;

  AclInfo acl;
};

} // namespace lpa
