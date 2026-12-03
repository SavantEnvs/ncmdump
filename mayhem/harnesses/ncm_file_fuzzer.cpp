// Fuzz target: a raw .ncm file through the whole ncmdump pipeline (container parser, key block,
// metadata, cover image, audio decryption, TagLib tag writing).
#include "ncm_common.h"

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
  ncmfuzz::silence_stdout();
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  ncmfuzz::run_pipeline(data, size);
  return 0;
}
