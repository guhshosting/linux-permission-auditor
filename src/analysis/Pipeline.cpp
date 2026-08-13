// SPDX-License-Identifier: MIT
#include "lpa/Pipeline.hpp"

#include <chrono>

#include "lpa/Analyzer.hpp"

namespace lpa {

PipelineResult runPipeline(const PipelineOptions &options,
                            const VerboseSink &verboseSink) {
  ScanOptions scanOptions;
  scanOptions.followSymlinks = options.followSymlinks;
  scanOptions.crossFilesystem = options.crossFilesystem;
  scanOptions.collectAcl = aclSupportCompiledIn();
  scanOptions.exclusions.addDefaults();
  for (const auto &e : options.extraExclusions) {
    scanOptions.exclusions.add(e);
  }

  Scanner scanner(scanOptions);
  Analyzer analyzer;
  PipelineResult result;

  const auto start = std::chrono::steady_clock::now();

  auto onRecord = [&](const FileRecord &rec) {
    if (rec.suid) {
      result.suidRecords.push_back(rec);
    }
    if (rec.sgid) {
      result.sgidRecords.push_back(rec);
    }
    if (isWorldWritable(rec.mode)) {
      result.worldWritableRecords.push_back(rec);
    }
    for (auto &finding : analyzer.analyze(rec)) {
      result.findings.push_back(std::move(finding));
    }
  };

  auto onError = [&](const ScanError &err) { result.errors.push_back(err); };

  auto onVerbose = [&](const std::string &msg) {
    if (verboseSink) {
      verboseSink(msg);
    }
  };

  result.stats = scanner.run(options.rootPath, onRecord, onError, onVerbose);

  const auto end = std::chrono::steady_clock::now();
  result.durationMs =
      std::chrono::duration_cast<std::chrono::milliseconds>(end - start)
          .count();

  return result;
}

} // namespace lpa
