// SPDX-License-Identifier: MIT
#include "lpa/KnownPaths.hpp"

#include <array>
#include <algorithm>

namespace lpa {

namespace {

// Directory prefixes treated as "common system locations" for SUID/SGID
// binaries. Kept intentionally short and well-known -- anything outside
// these is not automatically dangerous, just worth a second look.
constexpr std::array<const char *, 10> kSystemLocations = {
    "/bin",         "/sbin",        "/usr/bin",     "/usr/sbin",
    "/usr/local/bin", "/usr/local/sbin", "/usr/libexec", "/usr/lib",
    "/lib",         "/lib64"};

// Well-known SUID basenames shipped by common distributions (Debian/Ubuntu,
// RHEL/Fedora family). Not exhaustive -- absence from this list does not
// imply a binary is unexpected, it only means we don't have a specific
// "recognized system binary" annotation for it.
constexpr std::array<const char *, 24> kKnownSuidBasenames = {
    "passwd",      "sudo",        "su",           "pkexec",
    "mount",       "umount",      "newgrp",       "gpasswd",
    "chsh",        "chfn",        "chage",        "crontab",
    "ping",        "ping6",       "fusermount",   "fusermount3",
    "mount.nfs",   "mount.cifs",  "unix_chkpwd",  "pam_timestamp_check",
    "vmware-user-suid-wrapper", "Xorg", "dumpcap", "traceroute6.iputils"};

// Directories where a world-writable + sticky configuration is the normal,
// expected Linux behavior.
constexpr std::array<const char *, 4> kExpectedWorldWritableSticky = {
    "/tmp", "/var/tmp", "/dev/shm", "/var/lock"};

std::string basenameOf(const std::string &path) {
  auto pos = path.find_last_of('/');
  return pos == std::string::npos ? path : path.substr(pos + 1);
}

bool endsWith(const std::string &s, const std::string &suffix) {
  return s.size() >= suffix.size() &&
         s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

} // namespace

bool isCommonSystemLocation(const std::string &path) {
  const std::string dir =
      path.substr(0, path.find_last_of('/'));
  for (const char *loc : kSystemLocations) {
    if (dir == loc) {
      return true;
    }
  }
  return false;
}

bool isRecognizedSystemSuidBinary(const std::string &basename) {
  for (const char *name : kKnownSuidBasenames) {
    if (basename == name) {
      return true;
    }
  }
  return false;
}

bool isExpectedWorldWritableSticky(const std::string &path) {
  for (const char *loc : kExpectedWorldWritableSticky) {
    if (path == loc) {
      return true;
    }
  }
  return false;
}

std::optional<SensitiveFileRule> sensitiveFileRuleFor(const std::string &path) {
  // Exact-path rules for classic sensitive system files.
  static const std::vector<SensitiveFileRule> kExactRules = {
      {"/etc/shadow", false, 0640,
       "System password hash database; must not be group/other writable "
       "and should not be world-readable."},
      {"/etc/gshadow", false, 0640,
       "Group password hash database; same exposure risk as /etc/shadow."},
      {"/etc/sudoers", false, 0440,
       "Controls sudo privilege escalation; must not be writable by "
       "anyone other than root."},
      {"/etc/passwd", false, 0644,
       "World-readable by design, but must never be group/other writable."},
      {"/etc/group", false, 0644,
       "World-readable by design, but must never be group/other writable."},
  };

  for (const auto &rule : kExactRules) {
    if (path == rule.pathOrPattern) {
      return rule;
    }
  }

  const std::string base = basenameOf(path);

  // SSH host private keys: any file under /etc/ssh matching ssh_host_*_key
  // (and not ending in .pub) is a private key and must be tightly held.
  if (path.rfind("/etc/ssh/", 0) == 0 && base.rfind("ssh_host_", 0) == 0 &&
      !endsWith(base, ".pub")) {
    SensitiveFileRule rule;
    rule.pathOrPattern = path;
    rule.isGlob = false;
    rule.maxAllowedPerm = 0640;
    rule.description = "SSH host private key; must not be readable or "
                        "writable by group/other.";
    return rule;
  }

  // Personal SSH private keys under any user's ~/.ssh directory.
  if (path.find("/.ssh/") != std::string::npos && !endsWith(base, ".pub") &&
      base != "known_hosts" && base != "config" && base != "authorized_keys") {
    static const std::array<const char *, 4> kKeyPrefixes = {
        "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"};
    for (const char *prefix : kKeyPrefixes) {
      if (base.rfind(prefix, 0) == 0) {
        SensitiveFileRule rule;
        rule.pathOrPattern = path;
        rule.isGlob = false;
        rule.maxAllowedPerm = 0600;
        rule.description = "SSH private key; should be readable and "
                            "writable by its owner only.";
        return rule;
      }
    }
  }

  return std::nullopt;
}

} // namespace lpa
