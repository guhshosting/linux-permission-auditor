// SPDX-License-Identifier: MIT
#include "lpa/OutputFormatter.hpp"

#include <ctime>

#include "lpa/JsonWriter.hpp"
#include "lpa/Mode.hpp"
#include "lpa/Version.hpp"

namespace lpa {

namespace {

std::string isoTimestampNow() {
  std::time_t t = std::time(nullptr);
  std::tm tmv{};
  gmtime_r(&t, &tmv);
  char buf[32];
  std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tmv);
  return std::string(buf);
}

void writeAclInfo(JsonWriter &w, const AclInfo &acl) {
  w.key("acl");
  w.beginObject();
  const char *statusStr = "not_checked";
  switch (acl.status) {
  case AclStatus::NotChecked:
    statusStr = "not_checked";
    break;
  case AclStatus::Unsupported:
    statusStr = "unsupported";
    break;
  case AclStatus::Unavailable:
    statusStr = "unavailable";
    break;
  case AclStatus::ErrorChecking:
    statusStr = "error";
    break;
  case AclStatus::None:
    statusStr = "none";
    break;
  case AclStatus::Present:
    statusStr = "present";
    break;
  }
  w.field("status", statusStr);
  w.key("entries");
  w.beginArray();
  for (const auto &e : acl.entries) {
    w.beginObject();
    const char *kind = "unknown";
    switch (e.kind) {
    case AclEntryKind::NamedUser:
      kind = "user";
      break;
    case AclEntryKind::NamedGroup:
      kind = "group";
      break;
    case AclEntryKind::Mask:
      kind = "mask";
      break;
    case AclEntryKind::Other:
      kind = "other";
      break;
    case AclEntryKind::Unknown:
      kind = "unknown";
      break;
    }
    w.field("kind", kind);
    w.field("is_default", e.isDefault);
    if (e.id.has_value()) {
      w.field("id", *e.id);
    }
    if (e.name.has_value()) {
      w.field("name", *e.name);
    }
    w.field("read", e.canRead);
    w.field("write", e.canWrite);
    w.field("execute", e.canExecute);
    w.endObject();
  }
  w.endArray();
  w.endObject();
}

void writeFileRecord(JsonWriter &w, const FileRecord &rec) {
  w.field("path", rec.path);
  w.field("file_type", fileTypeName(rec.type));
  w.field("uid", static_cast<unsigned long long>(rec.uid));
  w.field("gid", static_cast<unsigned long long>(rec.gid));
  if (rec.userName.has_value()) {
    w.field("username", *rec.userName);
  } else {
    w.key("username");
    w.nullValue();
  }
  if (rec.groupName.has_value()) {
    w.field("groupname", *rec.groupName);
  } else {
    w.key("groupname");
    w.nullValue();
  }
  w.field("mode_octal", toOctalString(rec.mode));
  w.field("mode_symbolic", toSymbolicString(rec.mode, rec.type));
  w.field("suid", rec.suid);
  w.field("sgid", rec.sgid);
  w.field("sticky", rec.sticky);
  w.field("size_bytes", static_cast<long long>(rec.size));
  if (rec.symlinkTarget.has_value()) {
    w.field("symlink_target", *rec.symlinkTarget);
    w.field("symlink_broken", rec.symlinkBroken);
    w.field("symlink_cycle", rec.symlinkIsCycle);
  }
  if (rec.isMountBoundary) {
    w.field("mount_boundary", true);
    if (rec.mountFsType.has_value()) {
      w.field("mount_fstype", *rec.mountFsType);
    }
  }
  writeAclInfo(w, rec.acl);
}

void writeFinding(JsonWriter &w, const Finding &f) {
  w.beginObject();
  w.field("severity", severityName(f.severity));
  w.field("code", findingCodeToString(f.code));
  w.field("title", f.title);
  w.field("details", f.details);
  w.field("recommendation", f.recommendation);
  w.key("file");
  w.beginObject();
  writeFileRecord(w, f.record);
  w.endObject();
  w.endObject();
}

void writeScanConfig(JsonWriter &w, const PipelineOptions &opts) {
  w.key("scan_configuration");
  w.beginObject();
  w.field("root_path", opts.rootPath);
  w.field("follow_symlinks", opts.followSymlinks);
  w.field("cross_filesystem", opts.crossFilesystem);
  w.key("exclusions");
  w.beginArray();
  for (const auto &e : std::vector<std::string>{"/proc", "/sys", "/dev", "/run"}) {
    w.value(e);
  }
  for (const auto &e : opts.extraExclusions) {
    w.value(e);
  }
  w.endArray();
  w.endObject();
}

void writeStatistics(JsonWriter &w, const PipelineResult &result) {
  w.key("statistics");
  w.beginObject();
  w.field("files_scanned", result.stats.filesScanned);
  w.field("directories_scanned", result.stats.directoriesScanned);
  w.field("symlinks_scanned", result.stats.symlinksScanned);
  w.field("other_scanned", result.stats.otherScanned);
  w.field("permission_errors", result.stats.permissionErrors);
  w.field("mount_boundaries_skipped", result.stats.mountBoundariesSkipped);
  w.field("excluded_paths", result.stats.excludedPaths);
  w.field("scan_duration_ms", result.durationMs);
  w.endObject();
}

void writeSummary(JsonWriter &w, const Summary &s) {
  w.key("summary");
  w.beginObject();
  w.field("critical", s.critical);
  w.field("warning", s.warning);
  w.field("info", s.info);
  w.endObject();
}

void writePermissionErrors(JsonWriter &w, const std::vector<ScanError> &errors) {
  w.key("permission_errors");
  w.beginArray();
  for (const auto &e : errors) {
    w.beginObject();
    w.field("path", e.path);
    w.field("errno", e.errnoValue);
    w.field("message", e.message);
    w.endObject();
  }
  w.endArray();
}

} // namespace

void renderJson(std::ostream &out, CommandKind cmd,
                 const PipelineResult &result, const PipelineOptions &opts,
                 const OutputOptions & /*outOpts*/) {
  JsonWriter w(out);
  w.beginObject();

  w.key("auditor");
  w.beginObject();
  w.field("name", kAppName);
  w.field("version", kVersionString);
  w.endObject();

  w.field("timestamp", isoTimestampNow());
  w.field("command", commandKindName(cmd));
  w.field("root_path", opts.rootPath);

  writeScanConfig(w, opts);
  writeStatistics(w, result);

  Summary summary = summarize(result.findings);
  writeSummary(w, summary);

  if (cmd == CommandKind::Suid || cmd == CommandKind::Sgid) {
    const auto &records =
        cmd == CommandKind::Suid ? result.suidRecords : result.sgidRecords;
    w.key("items");
    w.beginArray();
    for (const auto &rec : records) {
      w.beginObject();
      writeFileRecord(w, rec);
      w.endObject();
    }
    w.endArray();
  } else if (cmd == CommandKind::WorldWritable) {
    w.key("items");
    w.beginArray();
    for (const auto &rec : result.worldWritableRecords) {
      w.beginObject();
      writeFileRecord(w, rec);
      w.endObject();
    }
    w.endArray();
  }

  w.key("findings");
  w.beginArray();
  for (const auto &f : result.findings) {
    writeFinding(w, f);
  }
  w.endArray();

  writePermissionErrors(w, result.errors);

  w.endObject();
  out << "\n";
}

} // namespace lpa
