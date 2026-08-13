// SPDX-License-Identifier: MIT
#include "lpa/Mode.hpp"

#include "TestFramework.hpp"

using namespace lpa;

LPA_TEST(octal_string_common_modes) {
  LPA_ASSERT_EQ(toOctalString(0000), std::string("0000"));
  LPA_ASSERT_EQ(toOctalString(0400), std::string("0400"));
  LPA_ASSERT_EQ(toOctalString(0600), std::string("0600"));
  LPA_ASSERT_EQ(toOctalString(0644), std::string("0644"));
  LPA_ASSERT_EQ(toOctalString(0755), std::string("0755"));
  LPA_ASSERT_EQ(toOctalString(0777), std::string("0777"));
  LPA_ASSERT_EQ(toOctalString(04755), std::string("4755"));
  LPA_ASSERT_EQ(toOctalString(02775), std::string("2775"));
  LPA_ASSERT_EQ(toOctalString(01777), std::string("1777"));
}

LPA_TEST(octal_string_ignores_file_type_bits) {
  // S_IFREG | 0644 should still render as plain "0644".
  LPA_ASSERT_EQ(toOctalString(S_IFREG | 0644), std::string("0644"));
  LPA_ASSERT_EQ(toOctalString(S_IFDIR | 0755), std::string("0755"));
}

LPA_TEST(symbolic_regular_file) {
  LPA_ASSERT_EQ(toSymbolicString(S_IFREG | 0755, FileType::Regular),
                std::string("-rwxr-xr-x"));
  LPA_ASSERT_EQ(toSymbolicString(S_IFREG | 0644, FileType::Regular),
                std::string("-rw-r--r--"));
  LPA_ASSERT_EQ(toSymbolicString(S_IFREG | 0000, FileType::Regular),
                std::string("----------"));
  LPA_ASSERT_EQ(toSymbolicString(S_IFREG | 0777, FileType::Regular),
                std::string("-rwxrwxrwx"));
}

LPA_TEST(symbolic_directory_sticky) {
  LPA_ASSERT_EQ(
      toSymbolicString(S_IFDIR | S_ISVTX | 0777, FileType::Directory),
      std::string("drwxrwxrwt"));
  // Sticky bit set but no execute-other -> uppercase T.
  LPA_ASSERT_EQ(
      toSymbolicString(S_IFDIR | S_ISVTX | 0776, FileType::Directory),
      std::string("drwxrwxrwT"));
}

LPA_TEST(symbolic_suid_sgid) {
  LPA_ASSERT_EQ(toSymbolicString(S_IFREG | S_ISUID | 0755, FileType::Regular),
                std::string("-rwsr-xr-x"));
  LPA_ASSERT_EQ(toSymbolicString(S_IFREG | S_ISGID | 0755, FileType::Regular),
                std::string("-rwxr-sr-x"));
  // Special bit set without corresponding exec -> uppercase S.
  LPA_ASSERT_EQ(toSymbolicString(S_IFREG | S_ISUID | 0644, FileType::Regular),
                std::string("-rwSr--r--"));
  LPA_ASSERT_EQ(toSymbolicString(S_IFREG | S_ISGID | 0644, FileType::Regular),
                std::string("-rw-r-Sr--"));
}

LPA_TEST(symbolic_symlink_and_other_types) {
  LPA_ASSERT_EQ(toSymbolicString(S_IFLNK | 0777, FileType::Symlink),
                std::string("lrwxrwxrwx"));
  LPA_ASSERT_EQ(toSymbolicString(S_IFCHR | 0666, FileType::CharDevice),
                std::string("crw-rw-rw-"));
  LPA_ASSERT_EQ(toSymbolicString(S_IFBLK | 0660, FileType::BlockDevice),
                std::string("brw-rw----"));
  LPA_ASSERT_EQ(toSymbolicString(S_IFIFO | 0600, FileType::Fifo),
                std::string("prw-------"));
  LPA_ASSERT_EQ(toSymbolicString(S_IFSOCK | 0777, FileType::Socket),
                std::string("srwxrwxrwx"));
}

LPA_TEST(bit_predicates) {
  LPA_ASSERT(hasSuid(S_ISUID | 0755));
  LPA_ASSERT(!hasSuid(0755));
  LPA_ASSERT(hasSgid(S_ISGID | 0755));
  LPA_ASSERT(!hasSgid(0755));
  LPA_ASSERT(hasSticky(S_ISVTX | 0777));
  LPA_ASSERT(!hasSticky(0777));

  LPA_ASSERT(isWorldWritable(0002));
  LPA_ASSERT(!isWorldWritable(0755));
  LPA_ASSERT(isGroupWritable(0020));
  LPA_ASSERT(!isGroupWritable(0755));

  LPA_ASSERT(isAnyExecutable(0100));
  LPA_ASSERT(isAnyExecutable(0010));
  LPA_ASSERT(isAnyExecutable(0001));
  LPA_ASSERT(!isAnyExecutable(0666));
}

LPA_TEST(fileTypeFromMode_all_types) {
  LPA_ASSERT(fileTypeFromMode(S_IFREG) == FileType::Regular);
  LPA_ASSERT(fileTypeFromMode(S_IFDIR) == FileType::Directory);
  LPA_ASSERT(fileTypeFromMode(S_IFLNK) == FileType::Symlink);
  LPA_ASSERT(fileTypeFromMode(S_IFCHR) == FileType::CharDevice);
  LPA_ASSERT(fileTypeFromMode(S_IFBLK) == FileType::BlockDevice);
  LPA_ASSERT(fileTypeFromMode(S_IFIFO) == FileType::Fifo);
  LPA_ASSERT(fileTypeFromMode(S_IFSOCK) == FileType::Socket);
}
