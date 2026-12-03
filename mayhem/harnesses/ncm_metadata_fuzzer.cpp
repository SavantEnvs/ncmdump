// Fuzz target: the metadata section of a .ncm file. The metadata block is AES-128-ECB encrypted
// and base64-encoded, so byte mutations of a raw file cannot reach the JSON / NeteaseMusicMetadata
// code. This harness builds a well-formed container exactly as NetEase writes it, with metadata
// JSON text generated from the fuzz input (after the "music:" prefix), and runs it through the
// same NeteaseCrypt -> Dump -> FixMetadata pipeline as the CLI.
//
// Why generated JSON rather than raw bytes: when the metadata does not parse, upstream's
// NeteaseMusicMetadata(nullptr) leaves mRaw uninitialized and its destructor cJSON_Delete()s
// garbage, so every malformed input (including the empty one) crashes at that one PC and libFuzzer
// never iterates. That path stays fuzzed by ncm_file (any corrupt metadata block reaches it); this
// target always emits syntactically valid JSON whose keys, value types, nesting and string bytes
// all come from the input, so it explores how the metadata fields are interpreted (the artist
// list, non-string values, escapes, UTF-8) and how TagLib writes them.
#include "ncm_common.h"

#include <fuzzer/FuzzedDataProvider.h>
#include <vector>

#include "aes.h"
#include "base64.h"

namespace {

// Format constants of the .ncm container (src/ncmcrypt.cpp: NeteaseCrypt::sCoreKey/sModifyKey).
const unsigned char kCoreKey[16] = {0x68, 0x7A, 0x48, 0x52, 0x41, 0x6D, 0x73, 0x6F,
                                    0x35, 0x6B, 0x49, 0x6E, 0x62, 0x61, 0x78, 0x57};
const unsigned char kModifyKey[16] = {0x23, 0x31, 0x34, 0x6C, 0x6A, 0x6B, 0x5F, 0x21,
                                      0x5C, 0x5D, 0x26, 0x30, 0x55, 0x3C, 0x27, 0x28};
// The RC4-style audio key that follows "neteasecloudmusic" in the key block.
const char kAudioKey[] = "1234567890123456789012345678901234567890123456789012345678901234";

std::string aes_ecb_pkcs7(const unsigned char *key, const std::string &plain) {
  std::string p = plain;
  size_t pad = 16 - (p.size() % 16);
  p.append(pad, static_cast<char>(pad));
  AES aes(key);
  std::string out(p.size(), '\0');
  for (size_t i = 0; i < p.size(); i += 16)
    aes.encrypt(reinterpret_cast<const unsigned char *>(p.data() + i),
                reinterpret_cast<unsigned char *>(&out[i]));
  return out;
}

void put_u32(std::string &s, uint32_t v) { s.append(reinterpret_cast<const char *>(&v), 4); }

std::string g_prefix;  // container bytes up to the metadata block (constant)
std::string g_suffix;  // container bytes after it (constant)

void build_constant_parts() {
  // Header + key block.
  std::string key = aes_ecb_pkcs7(kCoreKey, std::string("neteasecloudmusic") + kAudioKey);
  for (auto &c : key) c ^= 0x64;
  g_prefix = "CTENFDAM";
  g_prefix.append(2, '\0');
  put_u32(g_prefix, static_cast<uint32_t>(key.size()));
  g_prefix += key;

  // Key box, as NeteaseCrypt::buildKeyBox derives it from the audio key.
  unsigned char box[256];
  for (int i = 0; i < 256; ++i) box[i] = static_cast<unsigned char>(i);
  const int keyLen = static_cast<int>(strlen(kAudioKey));
  unsigned char last = 0, off = 0;
  for (int i = 0; i < 256; ++i) {
    unsigned char swap = box[i];
    unsigned char c = (swap + last + static_cast<unsigned char>(kAudioKey[off++])) & 0xff;
    if (off >= keyLen) off = 0;
    box[i] = box[c];
    box[c] = swap;
    last = c;
  }

  // crc32 + image version (5 bytes), cover frame length, no cover image.
  g_suffix.append(5, '\0');
  put_u32(g_suffix, 0);
  put_u32(g_suffix, 0);

  // A minimal MP3 (ID3v2.4 header, empty tag, one silent MPEG-1 Layer III frame), encrypted with
  // the key box so Dump() decrypts it back and FixMetadata() takes the MP3 tagging path.
  std::string audio("ID3\x04\x00\x00\x00\x00\x00\x00", 10);
  std::string frame(417, '\0');
  frame[0] = '\xFF'; frame[1] = '\xFB'; frame[2] = '\x90'; frame[3] = '\x64';
  audio += frame;
  for (size_t i = 0; i < audio.size(); ++i) {
    int j = (i + 1) & 0xff;
    audio[i] ^= box[(box[j] + box[(box[j] + j) & 0xff]) & 0xff];
  }
  g_suffix += audio;
}

void gen_string(FuzzedDataProvider &fdp, std::string &out) {
  std::string raw = fdp.ConsumeRandomLengthString(48);
  out += '"';
  for (unsigned char c : raw) {
    if (c == '"' || c == '\\') {
      out += '\\';
      out += static_cast<char>(c);
    } else if (c < 0x20) {
      char buf[8];
      snprintf(buf, sizeof buf, "\\u%04x", c);
      out += buf;
    } else {
      out += static_cast<char>(c);  // printable ASCII and raw (possibly invalid) UTF-8 bytes
    }
  }
  out += '"';
}

const char *const kKeys[] = {"musicName", "album", "artist", "bitrate", "duration",
                             "format", "musicId", "alias"};

void gen_value(FuzzedDataProvider &fdp, std::string &out, int depth);

void gen_object(FuzzedDataProvider &fdp, std::string &out, int depth) {
  out += '{';
  size_t n = fdp.ConsumeIntegralInRange<size_t>(0, depth == 0 ? 8 : 3);
  for (size_t i = 0; i < n; ++i) {
    if (i) out += ',';
    if (fdp.ConsumeBool()) {
      out += '"';
      out += kKeys[fdp.ConsumeIntegralInRange<size_t>(0, 7)];
      out += '"';
    } else {
      gen_string(fdp, out);
    }
    out += ':';
    gen_value(fdp, out, depth + 1);
  }
  out += '}';
}

void gen_value(FuzzedDataProvider &fdp, std::string &out, int depth) {
  switch (fdp.ConsumeIntegralInRange<int>(0, depth >= 4 ? 4 : 6)) {
    case 0: gen_string(fdp, out); break;
    case 1: out += std::to_string(fdp.ConsumeIntegral<int64_t>()); break;
    case 2: {
      char buf[64];
      snprintf(buf, sizeof buf, "%.17g", fdp.ConsumeFloatingPoint<double>());
      // JSON has no inf/nan literals; emit them as large/negative numbers instead.
      std::string d(buf);
      out += (d.find_first_of("in") != std::string::npos) ? "1e999" : d;
      break;
    }
    case 3: out += fdp.ConsumeBool() ? "true" : "false"; break;
    case 4: out += "null"; break;
    case 5: {
      out += '[';
      size_t n = fdp.ConsumeIntegralInRange<size_t>(0, 4);
      for (size_t i = 0; i < n; ++i) {
        if (i) out += ',';
        gen_value(fdp, out, depth + 1);
      }
      out += ']';
      break;
    }
    default: gen_object(fdp, out, depth); break;
  }
}

}  // namespace

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
  ncmfuzz::silence_stdout();
  build_constant_parts();
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzedDataProvider fdp(data, size);
  std::string json;
  gen_object(fdp, json, 0);
  std::string meta = aes_ecb_pkcs7(kModifyKey, "music:" + json);
  meta = "163 key(Don't modify):" + Base64::Encode(meta);
  for (auto &c : meta) c ^= 0x63;

  std::string file = g_prefix;
  put_u32(file, static_cast<uint32_t>(meta.size()));
  file += meta;
  file += g_suffix;
  ncmfuzz::run_pipeline(reinterpret_cast<const uint8_t *>(file.data()), file.size());
  return 0;
}
