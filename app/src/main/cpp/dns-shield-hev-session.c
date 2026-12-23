// Hev keeps a stop requested outside its run loop for the next invocation.
// Its public API has no reset. Keep access to this private flag local to
// the generated translation unit without modifying the pinned submodule.
#define hev_socks5_tunnel_run dns_shield_run_tunnel
#include "hev-socks5-tunnel.inc"
#undef hev_socks5_tunnel_run

void dns_shield_prepare_session(void) {
    // Only the exclusive owner calls this, before publishing the new thread.
    atomic_fetch_and(&tsync, ~SYNC_STOP);
}

int hev_socks5_tunnel_run(void) {
    int result = dns_shield_run_tunnel();
    // Hev closes its listener and accepted sessions, but half-open handshakes
    // and TIME_WAIT entries can outlive both. Drain them after the event loop
    // exits, BEFORE Hev tears down the thread's allocator and network interface.
    while (tcp_active_pcbs) {
        struct tcp_pcb *pcb = tcp_active_pcbs;
        tcp_err(pcb, NULL);
        tcp_clear_flags(pcb, TF_ACK_DELAY);
        tcp_abandon(pcb, 0);
    }
    while (tcp_tw_pcbs)
        tcp_abandon(tcp_tw_pcbs, 0);
    return result;
}
