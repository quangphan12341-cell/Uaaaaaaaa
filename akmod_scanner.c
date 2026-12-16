/*
 * akmod_scanner.c - iOS dylib (arm64) that finds the DECRYPTED AKMOD Lua chunk
 * inside the game's own memory and exfiltrates it over plain HTTP to a local
 * receiver (iSH / a-Shell python server on 127.0.0.1:8080).
 *
 * Why no hooks are needed: the mod loader malloc()s a buffer, decrypts the
 * 7 MB payload into it and hands that very buffer to luaL_loadbufferx. The
 * plaintext therefore sits in a RW page of our own process and starts with
 * the Lua 5.3 signature. We walk our own vm regions (mach_task_self_, no
 * entitlement required) and look for it. No symbols, no Frida, no jailbreak.
 *
 * Build (GitHub Actions macos runner, see build_workflow.yml):
 *   clang -O2 -arch arm64 -dynamiclib -isysroot $SDK -miphoneos-version-min=12.0 \
 *         akmod_scanner.c -o akmod_scanner.dylib
 * Inject with TrollFools (TrollStore) or ESign "inject dylib", then open the
 * game once; the dump lands in the receiver's dumps/ directory.
 */
#include <stdint.h>
#include <string.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>

#define RECV_PORT 8080
#define MIN_CANDIDATE (64 * 1024)
#define MAX_POST      (48 * 1024 * 1024)

static const uint8_t SIG[12] = {0x1b,'L','u','a',0x53,0x00,0x19,0x93,0x0d,0x0a,0x1a,0x0a};

/* portable core: returns number of candidate offsets written */
static int find_lua_chunks(const uint8_t *mem, size_t len, size_t *out, int maxout) {
    int n = 0;
    if (len < sizeof(SIG) + MIN_CANDIDATE) return 0;
    for (size_t i = 0; i + sizeof(SIG) + 8 <= len; i++) {
        if (mem[i] != 0x1b) continue;
        if (memcmp(mem + i, SIG, sizeof(SIG)) != 0) continue;
        /* sizes byte must be 4 or 8 (int/size_t widths used by real builds) */
        uint8_t si = mem[i + 12], ss = mem[i + 13];
        if (!((si == 4 || si == 8) && (ss == 4 || ss == 8))) continue;
        if (len - i < (size_t)MIN_CANDIDATE) continue;
        if (n < maxout) out[n] = i;
        n++;
    }
    return n;
}

static int post_bytes(const uint8_t *buf, size_t len) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET; sa.sin_port = htons(RECV_PORT);
    sa.sin_addr.s_addr = inet_addr("127.0.0.1");
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) != 0) { close(s); return -1; }
    char hdr[256];
    int hl = snprintf(hdr, sizeof(hdr),
        "POST /dump HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: %zu\r\n"
        "Content-Type: application/octet-stream\r\nConnection: close\r\n\r\n", len);
    send(s, hdr, hl, 0);
    size_t off = 0;
    while (off < len) {
        ssize_t w = send(s, buf + off, len - off, 0);
        if (w <= 0) break;
        off += (size_t)w;
    }
    close(s);
    return (off == len) ? 0 : -1;
}

static void *scan_thread(void *arg) {
    (void)arg;
    for (int round = 0; round < 180; round++) {          /* ~6 minutes window */
        mach_vm_address_t addr = 0;
        while (1) {
            mach_vm_size_t size = 0;
            vm_region_basic_info_data_64_t info;
            mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
            memory_object_name_t obj;
            kern_return_t kr = mach_vm_region(mach_task_self(), &addr, &size,
                VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &cnt, &obj);
            if (kr != KERN_SUCCESS) break;
            if ((info.protection & VM_PROT_READ) && size >= MIN_CANDIDATE && size <= MAX_POST) {
                uint8_t *mem = (uint8_t *)(uintptr_t)addr;
                volatile uint8_t probe;
                /* touch first byte; skip unmapped-on-demand pages safely enough */
                probe = mem[0]; (void)probe;
                static size_t hits[8];
                int n = find_lua_chunks(mem, (size_t)size, hits, 8);
                for (int i = 0; i < n; i++) {
                    size_t avail = (size_t)size - hits[i];
                    post_bytes(mem + hits[i], avail > MAX_POST ? MAX_POST : avail);
                }
            }
            addr += size;
        }
        sleep(2);
    }
    return NULL;
}

__attribute__((constructor))
static void akmod_scanner_init(void) {
    pthread_t t;
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    pthread_create(&t, &at, scan_thread, NULL);
}
