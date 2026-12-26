#include "RejectedMetadata.h"
#include <arpa/inet.h>
#include <inttypes.h>
#include <limits.h>
#include <sys/syslimits.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pcap.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>

/* Darwin DLT_PFLOG layout, checked against Apple XNU's public
 * bsd/net/if_pflog.h and if_pflog.c. Only documented offsets are used;
 * if the header length/family changes we fail closed (no guessed metadata).
 * UID/PID are host order, packet addresses and ports network order.
 * Reference: https://github.com/apple-oss-distributions/xnu/tree/main/bsd/net
 */
// Darwin's NO_PID (bsd/sys/proc_internal.h) is a positive number just above the
// largest real PID (99999), not 0 or -1. In the public source pf_socket_lookup()
// only ever fills UID/GID, so PF reports this value for every packet.
#define TR_DARWIN_NO_PID 100000
static uint16_t be16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static int safe_if_name(const uint8_t *bytes, char output[17]) {
    unsigned i = 0;
    for (; i < 16 && bytes[i]; ++i) {
        unsigned c = bytes[i];
        if (!(c >= '0' && c <= '9') && !(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z')) return 0;
        output[i] = (char)c;
    }
    if (i == 0 || i == 16) return 0;
    output[i] = 0; return 1;
}

int tr_decode_rejected_metadata(const uint8_t *b, size_t n,
        int64_t sec, int32_t usec, char *out, size_t cap) {
    // 61 bytes actual header + alignment to 64; only PF_DROP=1, PF_OUT=2.
    if (!b || !out || cap < 256 || n < 64 || b[0] != 61 || b[2] != 1 || b[60] != 2 ||
        sec < 0 || usec < 0 || usec > 999999) return 0;
    char iface[17]; if (!safe_if_name(b + 4, iface)) return 0;
    const uint8_t *p = b + 64; size_t len = n - 64;
    char ip[INET6_ADDRSTRLEN];
    unsigned proto; size_t off; int has_port = 1;
    if (b[1] == AF_INET && len >= 20 && (p[0] >> 4) == 4) {
        off = (size_t)(p[0] & 15) * 4;
        if (off < 20 || off > len || !inet_ntop(AF_INET, p+16, ip, sizeof(ip))) return 0;
        size_t iplen=be16(p+2); if (iplen < off) return 0; if (iplen < len) len=iplen;
        proto = p[9]; if (be16(p+6) & 0x1fff) has_port = 0;
    } else if (b[1] == AF_INET6 && len >= 40 && (p[0] >> 4) == 6) {
        if (!inet_ntop(AF_INET6, p+24, ip, sizeof(ip))) return 0;
        proto = p[6]; off = 40;
        size_t iplen=(size_t)be16(p+4)+40; if (iplen > 40 && iplen < len) len=iplen;
        // Only traverse bounded, recognized extension headers. Unknown or
        // truncated headers retain the address/protocol, never invent a port.
        for (unsigned i = 0; i < 8; ++i) {
            if (proto == 0 || proto == 43 || proto == 60 || proto == 51) {
                if (len - off < 2) { has_port = 0; break; }
                size_t ext = proto == 51 ? ((size_t)p[off+1] + 2)*4 : ((size_t)p[off+1]+1)*8;
                if (ext > len-off) { has_port = 0; break; }
                proto=p[off]; off+=ext;
            } else if (proto == 44) {
                if (len-off < 8) { has_port=0; break; }
                if (be16(p+off+2)&0xfff8) has_port=0;
                proto=p[off]; off+=8;
                if (!has_port) break;
            } else break;
        }
    } else return 0;
    char port[12] = "null", uid[16] = "null", pid[16] = "null";
    if (has_port && (proto == IPPROTO_TCP || proto == IPPROTO_UDP) && off <= len && len-off >= 4)
        snprintf(port, sizeof(port), "%u", (unsigned)be16(p+off+2));
    uint32_t u; int32_t id;
    memcpy(&u,b+44,4); memcpy(&id,b+48,4);
    // NO_PID and UID_MAX are explicit unknowns; never use rule creator PID.
    if (id > 0 && id < TR_DARWIN_NO_PID) snprintf(pid,sizeof(pid),"%" PRId32,id);
    if (u != UID_MAX && u != UINT32_MAX) snprintf(uid,sizeof(uid),"%" PRIu32,u);
    int written = snprintf(out,cap,
        "{\"time_unix\":%" PRId64 ".%06" PRId32 ",\"direction\":\"out\",\"verdict\":\"drop\","
        "\"interface\":\"%s\",\"destination\":\"%s\",\"port\":%s,\"protocol\":%u,\"uid\":%s,\"pid\":%s}",
        sec,usec,iface,ip,port,proto,uid,pid);
    return written > 0 && (size_t)written < cap ? written : 0;
}

void *tr_open_rejected_reader(const char *name) {
    // Open only the dedicated pseudo-interface, never "any", physical or utun.
    if (!name || strncmp(name,"pflog",5) || strlen(name) > 7) return NULL;
    const char *q=name+5; if (!*q) return NULL;
    for (;*q;q++) if (*q<'0'||*q>'9') return NULL;
    char err[PCAP_ERRBUF_SIZE] = {0};
    // 128-byte snaplen is sufficient for the IP header and most ports.
    // Any bytes after the header are discarded in memory; no pcap writer.
    pcap_t *p = pcap_open_live(name,128,0,100,err);
    if (!p) return NULL;
    if (pcap_datalink(p) != DLT_PFLOG || pcap_setnonblock(p,1,err) != 0) {
        pcap_close(p); return NULL;
    }
    return p;
}

int tr_next_rejected_metadata(void *reader, char *out, size_t cap) {
    struct pcap_pkthdr *header = NULL; const u_char *bytes = NULL;
    int result = pcap_next_ex(reader,&header,&bytes);
    if (result <= 0) return result == 0 ? 0 : -1;
    int decoded = tr_decode_rejected_metadata(bytes,header->caplen,
        header->ts.tv_sec,header->ts.tv_usec,out,cap);
    return decoded > 0 ? 1 : 2;
}
uint64_t tr_rejected_reader_drops(void *reader) {
    struct pcap_stat st; memset(&st,0,sizeof(st));
    if (pcap_stats(reader,&st) != 0) return UINT64_MAX;
    return (uint64_t)st.ps_drop + (uint64_t)st.ps_ifdrop;
}
void tr_close_rejected_reader(void *reader) { if (reader) pcap_close(reader); }
