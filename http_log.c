/* Ensure we are compiling for the kernel */
#ifndef _KERNEL
#define _KERNEL
#endif

#include <sys/param.h>
#include <sys/module.h>
#include <sys/kernel.h>
#include <sys/systm.h>
#include <sys/mbuf.h>
#include <sys/socket.h>
#include <sys/malloc.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/rmlock.h>

#include <net/if.h>
#include <net/vnet.h>
#include <net/if_var.h> 
#include <net/pfil.h>

#include <netinet/in.h>
#include <netinet/in_pcb.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/ip_var.h>

#include <machine/atomic.h>

static pfil_hook_t http_log_hook_handle;

static volatile u_int total_dropped = 0;

static int m_search(struct mbuf *m, const char *key)
{
    int keylen = strlen(key);
    int total_len;
    int offset;
    char buffer[64]; 
    
    total_len = m_length(m, NULL);

    if (total_len < keylen) return (0);

    for (offset = 0; offset <= total_len - keylen; offset++) {
        m_copydata(m, offset, 1, buffer);
        if (buffer[0] == key[0]) {
            m_copydata(m, offset, keylen, buffer);
            if (memcmp(buffer, key, keylen) == 0) {
                return (1); 
            }
        }
    }
    return (0);
}

static pfil_return_t http_log_hook(struct mbuf **mp, struct ifnet *ifp, int flags, 
              void *ruleset, struct inpcb *inp)
{
    struct mbuf *m = *mp;
    struct ip *ip;
    struct tcphdr *tcp;
    int ip_hlen;
    char src[INET_ADDRSTRLEN];
    char dst[INET_ADDRSTRLEN];
    const char *ifname;
    int pkt_len; /* Variable to store packet size */

    if (ifp == NULL) return (PFIL_PASS);
    ifname = if_name(ifp);
    
    if (strcmp(ifname, "em0") != 0) return (PFIL_PASS);
    if (m->m_len < sizeof(struct ip)) return (PFIL_PASS);

    ip = mtod(m, struct ip *);
    if (ip->ip_p != IPPROTO_TCP) return (PFIL_PASS);

    ip_hlen = ip->ip_hl << 2;
    if (m->m_len < ip_hlen + sizeof(struct tcphdr)) return (PFIL_PASS);

    tcp = (struct tcphdr *)((char *)ip + ip_hlen);

    if (ntohs(tcp->th_dport) == 80 || ntohs(tcp->th_sport) == 80) {
        
        if (m_search(m, "blocked.com")) {
            
            pkt_len = m_length(m, NULL);
            atomic_add_int(&total_dropped, 1);

            inet_ntop(AF_INET, &ip->ip_src, src, sizeof(src));
            inet_ntop(AF_INET, &ip->ip_dst, dst, sizeof(dst));

            printf("HTTP_LOG: [BLOCK] Dropped #%u (Size: %d bytes) | %s -> %s\n",
                total_dropped,
                pkt_len,
                src, dst
            );

            m_freem(*mp);
            *mp = NULL;
            return (PFIL_DROPPED);
        }
    }

    return (PFIL_PASS);
}

static int http_log_modevent(module_t mod __unused, int event, void *arg __unused)
{
    struct pfil_hook_args pha;
    struct pfil_link_args pla;
    int error = 0;

    switch (event) {
    case MOD_LOAD:
        printf("HTTP_LOG: Module loading...\n");
        
        total_dropped = 0;

        bzero(&pha, sizeof(pha));
        pha.pa_version = PFIL_VERSION;
        pha.pa_flags = PFIL_IN;
        pha.pa_type = PFIL_TYPE_IP4;
        pha.pa_modname = "http_log";
        pha.pa_rulname = "default";
        pha.pa_mbuf_chk = http_log_hook;

        http_log_hook_handle = pfil_add_hook(&pha);
        
        bzero(&pla, sizeof(pla));
        pla.pa_flags = PFIL_IN | PFIL_HEADPTR | PFIL_HOOKPTR;
        pla.pa_head = V_inet_pfil_head;
        pla.pa_hook = http_log_hook_handle;

        error = pfil_link(&pla);
        if (error != 0) {
            printf("HTTP_LOG: Failed to link pfil hook: %d\n", error);
            pfil_remove_hook(http_log_hook_handle);
            return (error);
        }
        
        printf("HTTP_LOG: Module loaded. Counter is set to 0.\n");
        break;

    case MOD_UNLOAD:
        printf("HTTP_LOG: Module unloading. Final Drop Count: %u\n", total_dropped);
        if (http_log_hook_handle != NULL) {
            pfil_remove_hook(http_log_hook_handle);
        }
        break;

    default:
        error = EOPNOTSUPP;
        break;
    }

    return (error);
}

static moduledata_t http_log_mod = {
    "http_log",
    http_log_modevent,
    NULL
};

DECLARE_MODULE(http_log, http_log_mod, SI_SUB_DRIVERS, SI_ORDER_MIDDLE);
