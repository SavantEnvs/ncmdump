// Shared helpers for the ncmdump fuzz harnesses (mayhem/ layer, not upstream code).
#pragma once

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <filesystem>
#include <iostream>
#include <streambuf>
#include <string>
#include <unistd.h>

#include "ncmcrypt.h"

namespace ncmfuzz {

// NeteaseCrypt prints "[Warn]" lines to std::cout for every file without metadata or cover;
// discard them (read-only process state, set once).
struct NullBuf : std::streambuf {
  int overflow(int c) override { return c; }
};

inline void silence_stdout() {
  static NullBuf nb;
  std::cout.rdbuf(&nb);
}

// A fresh private scratch dir under $TMPDIR (default /tmp), created once per process. Every
// input is written, dumped and removed inside it, so no state survives between inputs.
inline const std::filesystem::path &scratch_dir() {
  static std::filesystem::path dir = [] {
    const char *t = getenv("TMPDIR");
    std::string tmpl = std::string(t && *t ? t : "/tmp") + "/ncmfuzz-XXXXXX";
    if (!mkdtemp(&tmpl[0])) abort();
    return std::filesystem::path(tmpl);
  }();
  return dir;
}

// The CLI path: `ncmdump <file>` == NeteaseCrypt(path) -> Dump(outdir) -> FixMetadata().
inline void run_pipeline(const uint8_t *data, size_t size) {
  const std::filesystem::path &dir = scratch_dir();
  std::filesystem::path in = dir / "input.ncm";
  std::filesystem::path out = dir / "out";
  std::filesystem::create_directories(out);
  FILE *f = fopen(in.c_str(), "wb");
  if (!f) abort();
  if (size && fwrite(data, 1, size, f) != size) abort();
  fclose(f);
  try {
    NeteaseCrypt crypt(in.string());
    crypt.Dump(out.string());
    crypt.FixMetadata();
  } catch (const std::exception &) {
    // NeteaseCrypt reports malformed files with std::invalid_argument; the CLI catches and
    // reports them the same way (src/main.cpp processFile).
  }
  std::error_code ec;
  std::filesystem::remove_all(out, ec);
  std::filesystem::remove(in, ec);
}

}  // namespace ncmfuzz
