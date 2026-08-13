// SPDX-License-Identifier: MIT
#include "lpa/FilesCommand.hpp"

#include <ctime>
#include <vector>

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

void writeJsonRecord(JsonWriter &w, const FileRecord &rec) {
  w.beginObject();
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
  w.endObject();
}

} // namespace

ScanStats runFilesCommand(const PipelineOptions &options,
                           const std::string &format, std::ostream &out,
                           const OutputOptions &outOpts,
                           const VerboseSink &verboseSink) {
  ScanOptions scanOptions;
  scanOptions.followSymlinks = options.followSymlinks;
  scanOptions.crossFilesystem = options.crossFilesystem;
  scanOptions.collectAcl = false; // inventory listing does not need ACL detail
  scanOptions.exclusions.addDefaults();
  for (const auto &e : options.extraExclusions) {
    scanOptions.exclusions.add(e);
  }

  Scanner scanner(scanOptions);

  JsonWriter writer(out);
  bool jsonMode = (format == "json");
  bool markdownMode = (format == "markdown");

  if (jsonMode) {
    writer.beginObject();
    writer.key("auditor");
    writer.beginObject();
    writer.field("name", kAppName);
    writer.field("version", kVersionString);
    writer.endObject();
    writer.field("timestamp", isoTimestampNow());
    writer.field("command", "files");
    writer.field("root_path", options.rootPath);
    writer.key("files");
    writer.beginArray();
  } else if (markdownMode) {
    out << "# " << kAppDisplayName << " -- File Inventory\n\n";
    out << "Root path: `" << options.rootPath << "`\n\n";
    out << "| Mode | Owner | Group | Type | Path |\n|---|---|---|---|---|\n";
  } else {
    out << kAppDisplayName << " " << kVersionString << "\n";
    out << "File Inventory: " << options.rootPath << "\n";
    out << std::string(20, '-') << "\n";
  }

  auto onRecord = [&](const FileRecord &rec) {
    if (jsonMode) {
      writeJsonRecord(writer, rec);
    } else if (markdownMode) {
      out << "| `" << toOctalString(rec.mode) << "` | "
          << rec.userName.value_or("uid:" + std::to_string(rec.uid)) << " | "
          << rec.groupName.value_or("gid:" + std::to_string(rec.gid)) << " | "
          << fileTypeName(rec.type) << " | `" << rec.path << "` |\n";
    } else {
      out << toSymbolicString(rec.mode, rec.type) << " "
          << toOctalString(rec.mode) << " "
          << rec.userName.value_or("uid:" + std::to_string(rec.uid)) << " "
          << rec.groupName.value_or("gid:" + std::to_string(rec.gid)) << " "
          << rec.path << "\n";
    }
  };

  std::vector<ScanError> errors;
  auto onError = [&](const ScanError &err) {
    if (!outOpts.quiet) {
      errors.push_back(err);
    }
  };

  ScanStats stats = scanner.run(options.rootPath, onRecord, onError, verboseSink);

  if (jsonMode) {
    writer.endArray(); // files
    writer.key("statistics");
    writer.beginObject();
    writer.field("files_scanned", stats.filesScanned);
    writer.field("directories_scanned", stats.directoriesScanned);
    writer.field("symlinks_scanned", stats.symlinksScanned);
    writer.field("permission_errors", stats.permissionErrors);
    writer.endObject();
    writer.key("permission_errors");
    writer.beginArray();
    for (const auto &e : errors) {
      writer.beginObject();
      writer.field("path", e.path);
      writer.field("errno", e.errnoValue);
      writer.field("message", e.message);
      writer.endObject();
    }
    writer.endArray();
    writer.endObject();
    out << "\n";
  } else if (markdownMode) {
    out << "\nFiles scanned: " << stats.filesScanned
        << ", Directories scanned: " << stats.directoriesScanned
        << ", Permission errors: " << stats.permissionErrors << "\n";
  } else {
    out << "\nFiles scanned: " << stats.filesScanned
        << " | Directories scanned: " << stats.directoriesScanned
        << " | Symlinks scanned: " << stats.symlinksScanned
        << " | Permission errors: " << stats.permissionErrors << "\n";
  }

  return stats;
}

} // namespace lpa
