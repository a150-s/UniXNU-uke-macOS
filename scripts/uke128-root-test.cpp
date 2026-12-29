// Host-only test: use the production ShengUfs parser against a 6-block GPT
// snapshot plus one SHNGROOT block from stdin. No device or file writes.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <io.h>
#include <fcntl.h>
#include <windows.h>
#include <bcrypt.h>
#define bzero(p,n) memset((p),0,(n))
struct SHA256_CTX { BCRYPT_HASH_HANDLE h; };
static void SHA256_Init(SHA256_CTX *s) {
  if (BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &s->h, nullptr, 0, nullptr, 0, 0)) abort();
}
static void SHA256_Update(SHA256_CTX *s, uint8_t *b, unsigned n) {
  if (BCryptHashData(s->h, b, n, 0)) abort();
}
static void SHA256_Final(uint8_t *out, SHA256_CTX *s) {
  if (BCryptFinishHash(s->h, out, 32, 0) || BCryptDestroyHash(s->h)) abort();
}
#else
#include <strings.h>
#include <openssl/sha.h>
#endif
static struct {
  const char *stage;
  uint64_t first, last;
  uint32_t magic0, magic1, manifest, windows;
} gRootDiagnostic;
static const int kIOReturnSuccess = 0;
static uint8_t blocks[7 * 4096];
static int hostRead4k(unsigned lun, uint64_t lba, uint32_t count, uint8_t *dst) {
  if (lun != 0 || !count || count > 4) return -1;
  if (lba == 0x2d3000 && count == 1) lba = 6;
  else if (lba >= 6 || count > 6 - lba) return -1;
  memcpy(dst, blocks + lba * 4096, count * 4096);
  return 0;
}
#include "../drivers/ShengUfs/RootLayout.h"

int main() {
#ifdef _WIN32
  _setmode(_fileno(stdin), _O_BINARY);
#endif
  if (fread(blocks, 1, sizeof blocks, stdin) != sizeof blocks || getchar() != EOF) return 2;
  RootLayout layout{};
  const char *why = "";
  if (!findRootLayout(&layout, &why)) {
    printf("GPT refused: %s\n", why);
    return 3;
  }
  printf("first=%llu last=%llu image=%llu manifest=%u windows=%u objects=%u\n",
         (unsigned long long)layout.userdataFirst, (unsigned long long)layout.userdataLast,
         (unsigned long long)layout.imageBytes, layout.manifestStatus, layout.windows, layout.objects);
  if (layout.manifestStatus) return 4;
  if (layout.userdataFirst != 0x2d3000 || layout.userdataLast != 0x1d497fa ||
      layout.imageBytes != 17603493888ULL || layout.windows != 3 || layout.objects != 3) return 5;
  const char *names[] = {"OS", "SystemOS", "App", "OS.vroot", "SystemOS.vroot", "App.vroot"};
  for (int i = 0; i < 6; ++i) {
    const auto &entry = i < 3 ? layout.window[i] : layout.object[i - 3];
    if (strcmp(entry.name, names[i])) return 6;
    printf("%s %llu %llu\n", entry.name, (unsigned long long)entry.offset,
           (unsigned long long)entry.size);
  }
  return 0;
}
