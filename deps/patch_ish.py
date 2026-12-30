#!/usr/bin/env python3
"""
Idempotent compatibility patches applied to deps/ish (OpenMinis/ish-arm64)
before compiling iOS static libraries and the native macOS rootfs builder:

1. kernel/uname.c: bound hostname copy with snprintf to prevent _FORTIFY_SOURCE
   aborts when host nodename exceeds 64 bytes.
2. asbestos/guest-arm64/gen.c:
   - ARMv8.3-A FEAT_LRCPC: LDAPR / LDAPRB / LDAPRH (used by Abseil/TCMalloc in agy)
   - ARMv8.4-A FEAT_LRCPC2: LDAPUR* / STLUR* unscaled immediate load-acquire/store-release
   - ARMv8.5-A SB speculation barrier (0xd50330ff)
3. fs/sock.h & fs/sock.c:
   - Fix 64-bit ARM64 struct cmsghdr ABI (8-byte cmsg_len + 8-byte alignment) so
     SCM_RIGHTS file-descriptor passing over AF_UNIX works for Go `urpc`/`exebox`
     tool execution in `agy`.
   - Fix recvmsg msg_controllen calculation, MSG_CMSG_CLOEXEC handling, scm memory
     leak, and replace open(".") with open("/dev/null") to avoid iOS sandbox aborts.
   - Handle receives on unnamed Darwin UNIX sockets without decoding an absent sender.
4. fs/pty.c & fs/tty.c:
   - Hang up PTY master reliably when all userland slave fds close (list_empty(&fds)),
     drain buffered output before returning EOF on hangup, check tty->hung_up inside
     blocking tty_read loops, and clear EPOLLET triggered_types in tty_hangup so
     Go's edge-triggered epoll netpoller never stalls waiting for tool completion.
5. kernel/pidfd.c & kernel/exit.c:
   - Fix pidfd_open race / already-zombied child handling so fast tool exits are
     never missed; fix multi-threaded do_wait scanning &parent->children.
   - Notify host process observers using the thread-group leader and exit status.
6. fs/poll.c:
   - Exempt long-lived `agy` / `antigravity` ACP server processes from the 60s
     non-TTY idle safety-valve auto-exit.
7. kernel/futex.c:
   - Use the guest's clock for absolute FUTEX_WAIT_BITSET deadlines to prevent
     timed waits from expiring early and making callers spin.
8. kernel/calls.h & kernel/exec.c:
   - Share the guest exec argument limit with the iOS process launchers.
"""

import os
import sys


def replace_once(path: str, old: str, new: str, marker: str, label: str) -> None:
    with open(path, "r", encoding="utf-8") as f:
        src = f.read()
    if marker in src:
        print(f"[patch_ish] {label}: already patched")
        return
    if old not in src:
        raise RuntimeError(f"Could not find anchor for {label} in {path}")
    src = src.replace(old, new, 1)
    with open(path, "w", encoding="utf-8") as f:
        f.write(src)
    print(f"[patch_ish] Patched {label}")


def patch_uname(ish_dir: str) -> None:
    replace_once(
        os.path.join(ish_dir, "kernel", "uname.c"),
        "    strcpy(uts->hostname, hostname);",
        '    snprintf(uts->hostname, sizeof(uts->hostname), "%s", hostname);',
        'snprintf(uts->hostname, sizeof(uts->hostname), "%s", hostname);',
        "kernel/uname.c (bounded hostname copy)",
    )


def patch_gen_c(ish_dir: str) -> None:
    path = os.path.join(ish_dir, "asbestos", "guest-arm64", "gen.c")
    with open(path, "r", encoding="utf-8") as f:
        src = f.read()

    changed = False

    # 1. ARMv8.5-A SB (Speculation Barrier, 0xd50330ff) alongside DMB/DSB/ISB
    sb_marker = "insn == 0xd50330ff"
    if sb_marker not in src:
        sb_anchor = '(insn & 0xfffff0ff) == 0xd50330df) {  // ISB'
        sb_replacement = (
            '(insn & 0xfffff0ff) == 0xd50330df ||  // ISB\n'
            '            insn == 0xd50330ff) {              // SB (ARMv8.5)'
        )
        if sb_anchor not in src:
            raise RuntimeError(f"Could not find ISB anchor in {path}")
        src = src.replace(sb_anchor, sb_replacement, 1)
        changed = True

    # 2. ARMv8.3-A LDAPR* (FEAT_LRCPC) + ARMv8.4-A LDAPUR*/STLUR* (FEAT_LRCPC2)
    lrcpc_marker = "FEAT_LRCPC"
    if lrcpc_marker not in src:
        lse_anchor = (
            "    // Atomic memory operations (LSE): LDADD/LDCLR/LDEOR/LDSET/LDUMAX/LDUMIN/LDSMAX/LDSMIN/SWP\n"
            "    // Encoding: size:111000:A:R:1:Rs:op:Rn:Rt (bits29-24=111000, bit21=1, bits11-10=00)\n"
            "    // A=acquire (bit23), R=release (bit22)\n"
            "    if ((insn & 0x3f200c00) == 0x38200000) {"
        )
        if lse_anchor not in src:
            raise RuntimeError(f"Could not find LSE anchor in {path}")

        lrcpc_code = """    // Load-Acquire RCpc Register (ARMv8.3-A FEAT_LRCPC): LDAPRB / LDAPRH / LDAPR
    // Encoding: size:111000:101:11111:1100:00:Rn:Rt
    // Must be matched before LSE atomics (which share bits29-24=111000, bit21=1, bits11-10=00).
    if ((insn & 0x3ffffc00) == 0x38bfc000) {
        uint32_t size = (insn >> 30) & 0x3;
        uint32_t rn = (insn >> 5) & 0x1f;
        uint32_t rt = insn & 0x1f;

        gen(state, (unsigned long) gadget_calc_addr_imm);
        gen(state, rn | (0ULL << 8));
        void (*load_gadget)(void) = NULL;
        switch (size) {
            case 0: load_gadget = gadget_load8; break;
            case 1: load_gadget = gadget_load16; break;
            case 2: load_gadget = gadget_load32; break;
            case 3: load_gadget = gadget_load64; break;
        }
        gen(state, (unsigned long) load_gadget);
        gen(state, (unsigned long) gadget_dmb);
        gen(state, (unsigned long) gadget_store_reg);
        gen(state, rt);
        return 1;
    }

    // Load-Acquire / Store-Release RCpc unscaled immediate (ARMv8.4-A FEAT_LRCPC2):
    // LDAPUR{B,H,SB,SH,SW} and STLUR{B,H}
    // Encoding: size:011001:0:opc:0:imm9:00:Rn:Rt
    if ((insn & 0x3f200c00) == 0x19000000) {
        uint32_t size = (insn >> 30) & 0x3;
        uint32_t opc = (insn >> 22) & 0x3;
        int32_t imm9 = (int32_t)((insn >> 12) & 0x1ff);
        if (imm9 & 0x100) imm9 |= ~0x1ff;
        uint32_t rn = (insn >> 5) & 0x1f;
        uint32_t rt = insn & 0x1f;

        if (opc == 0) {
            // STLUR{B,H}: DMB before + store
            void (*store_gadget)(void) = NULL;
            switch (size) {
                case 0: store_gadget = gadget_store8; break;
                case 1: store_gadget = gadget_store16; break;
                case 2: store_gadget = gadget_store32; break;
                case 3: store_gadget = gadget_store64; break;
            }
            gen(state, (unsigned long) gadget_load_reg);
            gen(state, rt);
            gen(state, (unsigned long) gadget_calc_addr_imm);
            gen(state, rn | ((int64_t)(int32_t)imm9 << 8));
            gen(state, (unsigned long) gadget_dmb);
            gen(state, (unsigned long) store_gadget);
            return 1;
        } else {
            // LDAPUR / LDAPURS: load + DMB after
            void (*load_gadget)(void) = NULL;
            if (opc == 1) {
                switch (size) {
                    case 0: load_gadget = gadget_load8; break;
                    case 1: load_gadget = gadget_load16; break;
                    case 2: load_gadget = gadget_load32; break;
                    case 3: load_gadget = gadget_load64; break;
                }
            } else if (opc == 2) {
                switch (size) {
                    case 0: load_gadget = gadget_load8_sx64; break;
                    case 1: load_gadget = gadget_load16_sx64; break;
                    case 2: load_gadget = gadget_load32_sx; break;
                    default: break;
                }
            } else if (opc == 3) {
                switch (size) {
                    case 0: load_gadget = gadget_load8_sx32; break;
                    case 1: load_gadget = gadget_load16_sx32; break;
                    default: break;
                }
            }
            if (!load_gadget) {
                gen_interrupt(state, INT_UNDEFINED);
                return 0;
            }
            gen(state, (unsigned long) gadget_calc_addr_imm);
            gen(state, rn | ((int64_t)(int32_t)imm9 << 8));
            gen(state, (unsigned long) load_gadget);
            gen(state, (unsigned long) gadget_dmb);
            gen(state, (unsigned long) gadget_store_reg);
            gen(state, rt);
            return 1;
        }
    }

"""
        src = src.replace(lse_anchor, lrcpc_code + lse_anchor, 1)
        changed = True

    if changed:
        with open(path, "w", encoding="utf-8") as f:
            f.write(src)
        print("[patch_ish] Patched asbestos/guest-arm64/gen.c (LDAPR/LDAPUR/STLUR/SB)")
    else:
        print("[patch_ish] asbestos/guest-arm64/gen.c already patched")


def patch_sock_scm_rights(ish_dir: str) -> None:
    # 1. fs/sock.h: 64-bit ARM64 cmsghdr_ layout (uint64_t len, 8-byte alignment) + MSG_CMSG_CLOEXEC_
    sock_h = os.path.join(ish_dir, "fs", "sock.h")
    old_cmsg = """struct cmsghdr_ {
    dword_t len;
    int_t level;
    int_t type;
    uint8_t data[];
};
#define SCM_RIGHTS_ 1
// copied and ported from musl
#define CMSG_LEN_(cmsg) (((cmsg)->len + sizeof(dword_t) - 1) & ~(dword_t)(sizeof(dword_t) - 1))
#define CMSG_NEXT_(cmsg) ((uint8_t *)(cmsg) + CMSG_LEN_(cmsg))
#define CMSG_NXTHDR_(cmsg, mhdr_end) ((cmsg)->len < sizeof (struct cmsghdr_) || \\
        CMSG_LEN_(cmsg) + sizeof(struct cmsghdr_) >= (size_t) (mhdr_end - (uint8_t *)(cmsg)) \\
        ? NULL : (struct cmsghdr_ *)CMSG_NEXT_(cmsg))"""

    new_cmsg = """struct cmsghdr_ {
#ifdef GUEST_ARM64
    uint64_t len;
#else
    dword_t len;
#endif
    int_t level;
    int_t type;
    uint8_t data[];
};
#define SCM_RIGHTS_ 1
#define MSG_CMSG_CLOEXEC_ 0x40000000
// copied and ported from musl (8-byte aligned on 64-bit ARM64, 4-byte on 32-bit x86)
#ifdef GUEST_ARM64
#define CMSG_ALIGN_(len) (((size_t)(len) + sizeof(uint64_t) - 1) & ~(sizeof(uint64_t) - 1))
#else
#define CMSG_ALIGN_(len) (((size_t)(len) + sizeof(dword_t) - 1) & ~(sizeof(dword_t) - 1))
#endif
#define CMSG_LEN_(cmsg) CMSG_ALIGN_((cmsg)->len)
#define CMSG_NEXT_(cmsg) ((uint8_t *)(cmsg) + CMSG_LEN_(cmsg))
#define CMSG_NXTHDR_(cmsg, mhdr_end) ((cmsg)->len < sizeof (struct cmsghdr_) || \\
        CMSG_LEN_(cmsg) + sizeof(struct cmsghdr_) > (size_t) (mhdr_end - (uint8_t *)(cmsg)) \\
        ? NULL : (struct cmsghdr_ *)CMSG_NEXT_(cmsg))"""

    replace_once(
        sock_h,
        old_cmsg,
        new_cmsg,
        "MSG_CMSG_CLOEXEC_",
        "fs/sock.h (64-bit ARM64 cmsghdr_ & CMSG_ALIGN_)",
    )

    # 2. fs/sock.c: safe sendmsg SCM_RIGHTS + fixed 64-bit recvmsg SCM_RIGHTS
    sock_c = os.path.join(ish_dir, "fs", "sock.c")

    old_send_scm = """    struct scm *scm = NULL;
    char real_msg_control[CMSG_SPACE(sizeof(int))]; // only used if actually sending an fd
    if (sock->socket.domain == AF_LOCAL_ && msg_control != NULL && msg_fake.msg_controllen >= sizeof(struct cmsghdr_)) {
        // figure out how many file descriptors we're sending
        uint8_t *mhdr_end = msg_control + msg_fake.msg_controllen;
        unsigned num_fds = 0;
        struct cmsghdr_ *cmsg;
        for (cmsg = (void *) msg_control; cmsg != NULL; cmsg = CMSG_NXTHDR_(cmsg, mhdr_end)) {
            if (cmsg->level != SOL_SOCKET_)
                continue;
            if (cmsg->type != SCM_RIGHTS_)
                return _EINVAL;
            num_fds += (cmsg->len - sizeof(struct cmsghdr_)) / sizeof(fd_t);
        }
        if (num_fds > 253) // *magic*
            return _EINVAL;

        if (num_fds > 0) {
            // send one (1) real fd and put the rest in a struct scm
            static int real_fd = -1;
            if (real_fd == -1) {
                real_fd = open(".", O_RDONLY);
                if (real_fd < 0)
                    ERRNO_DIE("no");
            }
            msg.msg_control = real_msg_control;
            msg.msg_controllen = sizeof(real_msg_control);
            struct cmsghdr *real_cmsg = CMSG_FIRSTHDR(&msg);
            real_cmsg->cmsg_level = SOL_SOCKET;
            real_cmsg->cmsg_type = SCM_RIGHTS;
            real_cmsg->cmsg_len = CMSG_LEN(sizeof(real_fd));
            memcpy(CMSG_DATA(real_cmsg), &real_fd, sizeof(real_fd));

            scm = malloc(sizeof(struct scm) + num_fds * sizeof(struct fd *));
            list_init(&scm->queue);
            scm->num_fds = num_fds;
            unsigned fd_i = 0;
            for (cmsg = (void *) msg_control; cmsg != NULL; cmsg = CMSG_NXTHDR_(cmsg, mhdr_end)) {
                if (cmsg->level != SOL_SOCKET_)
                    continue;
                fd_t *fds = (void *) cmsg->data;
                for (unsigned i = 0; i < (cmsg->len - sizeof(struct cmsghdr_)) / sizeof(fd_t); i++) {
                    STRACE(" sending fd %d", fds[i]);
                    scm->fds[fd_i++] = fd_retain(f_get(fds[i]));
                }
            }
            lock(&peer_lock);
            struct fd *peer = sock->socket.unix_peer;
            if (peer == NULL) {
                unlock(&peer_lock);
                err = _EPIPE;
                goto out_free_scm;
            }
            lock(&peer->lock);
            list_add_tail(&peer->socket.unix_scm, &scm->queue);
            unlock(&peer->lock);
            unlock(&peer_lock);
        }
    }

    msg.msg_flags = sock_flags_to_real(msg_fake.msg_flags);
    err = _EINVAL;
    if (msg.msg_flags < 0)
        goto out_free_scm;"""

    new_send_scm = """    struct scm *scm = NULL;
    char real_msg_control[CMSG_SPACE(sizeof(int))]; // only used if actually sending an fd
    if (sock->socket.domain == AF_LOCAL_ && msg_control != NULL && msg_fake.msg_controllen >= sizeof(struct cmsghdr_)) {
        // figure out how many file descriptors we're sending
        uint8_t *mhdr_end = msg_control + msg_fake.msg_controllen;
        unsigned num_fds = 0;
        struct cmsghdr_ *cmsg;
        for (cmsg = (void *) msg_control; cmsg != NULL; cmsg = CMSG_NXTHDR_(cmsg, mhdr_end)) {
            if (cmsg->len < sizeof(struct cmsghdr_) || (uint8_t *) cmsg + cmsg->len > mhdr_end) {
                err = _EINVAL;
                goto out_free_iov;
            }
            if (cmsg->level != SOL_SOCKET_)
                continue;
            if (cmsg->type != SCM_RIGHTS_) {
                err = _EINVAL;
                goto out_free_iov;
            }
            num_fds += (unsigned) ((cmsg->len - sizeof(struct cmsghdr_)) / sizeof(fd_t));
        }
        if (num_fds > 253) { // *magic*
            err = _EINVAL;
            goto out_free_iov;
        }

        if (num_fds > 0) {
            // send one (1) real fd and put the rest in a struct scm
            static int real_fd = -1;
            if (real_fd == -1) {
                real_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
                if (real_fd < 0)
                    real_fd = open(".", O_RDONLY);
                if (real_fd < 0)
                    ERRNO_DIE("no");
            }
            memset(real_msg_control, 0, sizeof(real_msg_control));
            msg.msg_control = real_msg_control;
            msg.msg_controllen = sizeof(real_msg_control);
            struct cmsghdr *real_cmsg = CMSG_FIRSTHDR(&msg);
            real_cmsg->cmsg_level = SOL_SOCKET;
            real_cmsg->cmsg_type = SCM_RIGHTS;
            real_cmsg->cmsg_len = CMSG_LEN(sizeof(real_fd));
            memcpy(CMSG_DATA(real_cmsg), &real_fd, sizeof(real_fd));

            scm = malloc(sizeof(struct scm) + num_fds * sizeof(struct fd *));
            if (scm == NULL) {
                err = _ENOMEM;
                goto out_free_iov;
            }
            list_init(&scm->queue);
            scm->num_fds = 0;
            for (cmsg = (void *) msg_control; cmsg != NULL; cmsg = CMSG_NXTHDR_(cmsg, mhdr_end)) {
                if (cmsg->level != SOL_SOCKET_)
                    continue;
                fd_t *fds = (void *) cmsg->data;
                unsigned count = (unsigned) ((cmsg->len - sizeof(struct cmsghdr_)) / sizeof(fd_t));
                for (unsigned i = 0; i < count; i++) {
                    STRACE(" sending fd %d", fds[i]);
                    struct fd *sent_fd = f_get(fds[i]);
                    if (sent_fd == NULL) {
                        err = _EBADF;
                        goto out_free_scm;
                    }
                    scm->fds[scm->num_fds++] = fd_retain(sent_fd);
                }
            }
            lock(&peer_lock);
            struct fd *peer = sock->socket.unix_peer;
            if (peer == NULL) {
                unlock(&peer_lock);
                err = _EPIPE;
                goto out_free_scm;
            }
            lock(&peer->lock);
            list_add_tail(&peer->socket.unix_scm, &scm->queue);
            unlock(&peer->lock);
            unlock(&peer_lock);
        }
    }

    // POSIX/Linux sendmsg ignores msghdr.msg_flags (output-only for recvmsg).
    msg.msg_flags = 0;"""

    replace_once(
        sock_c,
        old_send_scm,
        new_send_scm,
        'open("/dev/null", O_RDONLY | O_CLOEXEC)',
        "fs/sock.c (sys_sendmsg 64-bit SCM_RIGHTS & iOS /dev/null)",
    )

    old_recv_ctrl_setup = """    char real_msg_control[CMSG_SPACE(sizeof(int))] = {}; // only used if needed
    if (msg_fake.msg_controllen != 0) {"""
    new_recv_ctrl_setup = """    char real_msg_control[CMSG_SPACE(sizeof(int))] = {}; // only used if needed
    if (msg_fake.msg_control != 0 && msg_fake.msg_controllen != 0) {"""
    replace_once(
        sock_c,
        old_recv_ctrl_setup,
        new_recv_ctrl_setup,
        "msg_fake.msg_control != 0 && msg_fake.msg_controllen != 0",
        "fs/sock.c (sys_recvmsg msg_control null guard)",
    )

    old_recv_scm = """    // msg_control (changed)
    msg_fake.msg_controllen = 0;
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (sock->socket.domain == AF_LOCAL_ && cmsg != NULL &&
            cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
        int dummy_fd = ((int *) CMSG_DATA(cmsg))[0];
        close(dummy_fd);

        lock(&sock->lock);
        assert(!list_empty(&sock->socket.unix_scm));
        struct scm *scm = list_first_entry(&sock->socket.unix_scm, struct scm, queue);
        list_remove(&scm->queue);
        unlock(&sock->lock);

        if (res < 0) {
            scm_free(scm);
            return err;
        }

        uint8_t msg_control[sizeof(struct cmsghdr_) + scm->num_fds * sizeof(fd_t)];
        struct cmsghdr_ *cmsg = (void *) msg_control;
        cmsg->len = sizeof(msg_control);
        cmsg->level = SOL_SOCKET_;
        cmsg->type = SCM_RIGHTS_;
        fd_t *fds = (void *) cmsg->data;
        for (unsigned i = 0; i < scm->num_fds; i++) {
            fds[i] = f_install(scm->fds[i], 0);
            STRACE(" receiving fd %d", fds[i]);
        }
        if (user_write(msg_fake.msg_control, cmsg, cmsg->len))
            return _EFAULT;
        msg_fake.msg_controllen = msg.msg_controllen;
    }"""

    new_recv_scm = """    // msg_control (changed)
    uint_t guest_ctrl_cap = msg_fake.msg_controllen;
    msg_fake.msg_controllen = 0;
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (sock->socket.domain == AF_LOCAL_ && cmsg != NULL &&
            cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
        int dummy_fd = ((int *) CMSG_DATA(cmsg))[0];
        close(dummy_fd);

        lock(&sock->lock);
        struct scm *scm = NULL;
        if (!list_empty(&sock->socket.unix_scm)) {
            scm = list_first_entry(&sock->socket.unix_scm, struct scm, queue);
            list_remove(&scm->queue);
        }
        unlock(&sock->lock);

        if (scm != NULL) {
            if (res < 0) {
                scm_free(scm);
                return err;
            }

            size_t cmsg_len = sizeof(struct cmsghdr_) + scm->num_fds * sizeof(fd_t);
            size_t cmsg_space = CMSG_ALIGN_(cmsg_len);
            if (guest_ctrl_cap < cmsg_len) {
                msg.msg_flags |= MSG_CTRUNC;
                scm_free(scm);
            } else {
                uint8_t *guest_ctrl = malloc(cmsg_space);
                if (guest_ctrl == NULL) {
                    scm_free(scm);
                    return _ENOMEM;
                }
                memset(guest_ctrl, 0, cmsg_space);
                struct cmsghdr_ *gcmsg = (void *) guest_ctrl;
                gcmsg->len = cmsg_len;
                gcmsg->level = SOL_SOCKET_;
                gcmsg->type = SCM_RIGHTS_;
                fd_t *fds = (void *) gcmsg->data;
                int install_flags = (flags & MSG_CMSG_CLOEXEC_) ? O_CLOEXEC_ : 0;
                for (unsigned i = 0; i < scm->num_fds; i++) {
                    fds[i] = f_install(scm->fds[i], install_flags);
                    STRACE(" receiving fd %d", fds[i]);
                }
                free(scm);
                size_t copy_len = guest_ctrl_cap >= cmsg_space ? cmsg_space : cmsg_len;
                if (user_write(msg_fake.msg_control, guest_ctrl, copy_len)) {
                    free(guest_ctrl);
                    return _EFAULT;
                }
                free(guest_ctrl);
                msg_fake.msg_controllen = (uint_t) copy_len;
            }
        }
    }"""

    replace_once(
        sock_c,
        old_recv_scm,
        new_recv_scm,
        "uint_t guest_ctrl_cap = msg_fake.msg_controllen;",
        "fs/sock.c (sys_recvmsg 64-bit SCM_RIGHTS, MSG_CMSG_CLOEXEC_, msg_controllen)",
    )

    old_recv_name = """    struct msghdr msg;

    // msg_name
    char msg_name[msg_fake.msg_namelen];
    if (msg_fake.msg_name != 0) {
        msg.msg_name = msg_name;
        msg.msg_namelen = sizeof(msg_name);
    } else {
        msg.msg_name = NULL;
        msg.msg_namelen = 0;
    }"""
    new_recv_name = """    struct msghdr msg = {0};

    // Receive the full native sender address and apply the guest capacity on copyout.
    struct sockaddr_storage msg_name;
    if (msg_fake.msg_name != 0) {
        msg.msg_name = &msg_name;
        msg.msg_namelen = sizeof(msg_name);
    }"""
    replace_once(
        sock_c,
        old_recv_name,
        new_recv_name,
        "struct sockaddr_storage msg_name;",
        "fs/sock.c (use a full host recvmsg address buffer)",
    )

    old_recv_copy_name = """    // msg_name (changed)
    if (msg.msg_name != 0) {
        int err = sockaddr_write(msg_fake.msg_name, msg.msg_name, sizeof(msg_name), &msg.msg_namelen);
        if (err < 0)
            return err;
    }
    msg_fake.msg_namelen = msg.msg_namelen;"""
    new_recv_copy_name = """    // Darwin can return a zero-length sender for connected UNIX sockets.
    // The payload and descriptors may already have been received in that case.
    if (msg.msg_name != NULL && msg.msg_namelen >= offsetof(struct sockaddr, sa_data)) {
        int err = sockaddr_write(msg_fake.msg_name, msg.msg_name, msg_fake.msg_namelen, &msg.msg_namelen);
        if (err < 0)
            return err;
    } else {
        msg.msg_namelen = 0;
    }
    msg_fake.msg_namelen = msg.msg_namelen;"""
    replace_once(
        sock_c,
        old_recv_copy_name,
        new_recv_copy_name,
        "Darwin can return a zero-length sender for connected UNIX sockets.",
        "fs/sock.c (skip recvmsg copyout when the sender address is absent)",
    )


def patch_pty_tty(ish_dir: str) -> None:
    # 1. fs/pty.c: hang up master as soon as all userland slave fds close
    pty_c = os.path.join(ish_dir, "fs", "pty.c")
    old_slave_close = """static int pty_slave_close(struct tty *tty) {
    // If userland's reference count on the pty slave will go to 0,
    // hang up the pty master.  But the session leader may have a
    // reference, and the pty master always has a reference.
    if (tty->refcount - 1 == (tty->session ? 2 : 1)) {
        pty_hangup_other(tty);
    }
    return 0;
}"""
    new_slave_close = """static int pty_slave_close(struct tty *tty) {
    // Hang up the pty master as soon as all userland fds on the slave have closed,
    // even if zombie children still hold controlling-tty references in tgroup->tty.
    lock(&tty->fds_lock);
    bool no_fds = list_empty(&tty->fds);
    unlock(&tty->fds_lock);
    if (no_fds || tty->refcount - 1 == (tty->session ? 2 : 1)) {
        pty_hangup_other(tty);
    }
    return 0;
}"""
    replace_once(
        pty_c,
        old_slave_close,
        new_slave_close,
        "bool no_fds = list_empty(&tty->fds);",
        "fs/pty.c (pty_slave_close list_empty check)",
    )

    # 2. fs/tty.c:
    #   a) pty_is_half_closed_master also checks list_empty(&slave->fds)
    #   b) tty_read drains remaining tty->bufsize before returning EOF/EIO on hangup
    #   c) tty_read wait loops check tty->hung_up as well as pty_is_half_closed_master
    #   d) tty_hangup clears POLL_EDGETRIGGERED triggered_types so Go epoll netpoller wakes reliably
    tty_c = os.path.join(ish_dir, "fs", "tty.c")

    old_half_closed = """static bool pty_is_half_closed_master(struct tty *tty) {
    if (tty->driver != &pty_master)
        return false;

    struct tty *slave = tty->pty.other;
    // only time one tty lock is nested in another
    lock(&slave->lock);
    bool half_closed = slave->ever_opened && (slave->refcount == 1 || slave->hung_up);
    unlock(&slave->lock);
    return half_closed;
}"""
    new_half_closed = """static bool pty_is_half_closed_master(struct tty *tty) {
    if (tty->driver != &pty_master)
        return false;

    struct tty *slave = tty->pty.other;
    if (slave == NULL)
        return true;
    // only time one tty lock is nested in another
    lock(&slave->lock);
    bool ever_opened = slave->ever_opened;
    bool half_closed = ever_opened && (slave->refcount == 1 || slave->hung_up);
    unlock(&slave->lock);
    if (ever_opened && !half_closed) {
        lock(&slave->fds_lock);
        half_closed = list_empty(&slave->fds);
        unlock(&slave->fds_lock);
    }
    return half_closed;
}"""
    replace_once(
        tty_c,
        old_half_closed,
        new_half_closed,
        "half_closed = list_empty(&slave->fds);",
        "fs/tty.c (pty_is_half_closed_master fds check)",
    )

    old_read_entry = """    if (tty->hung_up || pty_is_half_closed_master(tty)) {
        unlock(&pids_lock);
        goto error;
    }"""
    new_read_entry = """    if (tty->bufsize == 0 && (tty->hung_up || pty_is_half_closed_master(tty))) {
        unlock(&pids_lock);
        goto error;
    }"""
    replace_once(
        tty_c,
        old_read_entry,
        new_read_entry,
        "if (tty->bufsize == 0 && (tty->hung_up || pty_is_half_closed_master(tty)))",
        "fs/tty.c (drain buffered output before EOF on PTY hangup)",
    )

    old_icanon_loop = """        while ((canon_size = tty_canon_size(tty)) == (size_t) -1) {
            err = _EIO;
            if (pty_is_half_closed_master(tty))
                goto error;"""
    new_icanon_loop = """        while ((canon_size = tty_canon_size(tty)) == (size_t) -1) {
            if (tty->hung_up || pty_is_half_closed_master(tty)) {
                if (tty->bufsize > 0) {
                    canon_size = tty->bufsize;
                    break;
                }
                err = 0;
                goto error;
            }"""
    replace_once(
        tty_c,
        old_icanon_loop,
        new_icanon_loop,
        "canon_size = tty->bufsize;",
        "fs/tty.c (ICANON wait loop hangup handling)",
    )

    old_raw_loop = """        while (tty->bufsize < min) {
            err = _EIO;
            if (pty_is_half_closed_master(tty))
                goto error;"""
    new_raw_loop = """        while (tty->bufsize < min) {
            if (tty->hung_up || pty_is_half_closed_master(tty)) {
                if (tty->bufsize > 0)
                    break;
                err = 0;
                goto error;
            }"""
    replace_once(
        tty_c,
        old_raw_loop,
        new_raw_loop,
        "while (tty->bufsize < min) {\n            if (tty->hung_up || pty_is_half_closed_master(tty))",
        "fs/tty.c (non-ICANON wait loop hangup handling)",
    )

    old_hangup_wake = """                if (pthread_mutex_trylock(&poll->lock.m) == 0) {
                    if (poll->notify_pipe[1] != -1)
                        write(poll->notify_pipe[1], "", 1);
                    unlock(&poll->lock);
                }"""
    new_hangup_wake = """                if (pthread_mutex_trylock(&poll->lock.m) == 0) {
                    if (poll_fd->types & POLL_EDGETRIGGERED)
                        poll_fd->triggered_types &= ~(POLL_READ | POLL_WRITE | POLL_ERR | POLL_HUP);
                    if (poll->notify_pipe[1] != -1)
                        write(poll->notify_pipe[1], "", 1);
                    unlock(&poll->lock);
                }"""
    replace_once(
        tty_c,
        old_hangup_wake,
        new_hangup_wake,
        "poll_fd->triggered_types &= ~(POLL_READ | POLL_WRITE | POLL_ERR | POLL_HUP);",
        "fs/tty.c (tty_hangup EPOLLET triggered_types reset)",
    )


def patch_pidfd_and_wait(ish_dir: str) -> None:
    # 1. kernel/pidfd.c: handle already-zombied process and close exit registration race
    pidfd_c = os.path.join(ish_dir, "kernel", "pidfd.c")
    old_pidfd = """    lock(&pids_lock);
    struct task *task = pid_get_task(pid);
    if (task == NULL) {
        unlock(&pids_lock);
        return _ESRCH;
    }
    // Linux restricts pidfd_open to thread-group leaders.
    bool is_leader = (task->group != NULL && task->group->leader == task);
    unlock(&pids_lock);
    if (!is_leader)
        return _EINVAL;

    struct fd *fd = adhoc_fd_create(&pidfd_ops);
    if (fd == NULL)
        return _ENOMEM;
    fd->pidfd.pid = pid;
    atomic_store_explicit(&fd->pidfd.exited, false, memory_order_relaxed);
    fd->flags = flags;

    lock(&pidfd_lock);
    list_add(&pidfd_list, &fd->pidfd_links);
    unlock(&pidfd_lock);"""

    new_pidfd = """    struct fd *fd = adhoc_fd_create(&pidfd_ops);
    if (fd == NULL)
        return _ENOMEM;
    fd->pidfd.pid = pid;
    fd->flags = flags;

    // Take pids_lock -> pidfd_lock (same lock order as do_exit -> pidfd_notify_exit)
    // so we observe already-zombied tasks and cannot miss a concurrent exit.
    lock(&pids_lock);
    struct task *task = pid_get_task_zombie(pid);
    if (task == NULL) {
        unlock(&pids_lock);
        fd_close(fd);
        return _ESRCH;
    }
    // Linux restricts pidfd_open to thread-group leaders.
    bool is_leader = (task->group != NULL && task->group->leader == task);
    if (!is_leader) {
        unlock(&pids_lock);
        fd_close(fd);
        return _EINVAL;
    }
    atomic_store_explicit(&fd->pidfd.exited, task->zombie, memory_order_release);
    lock(&pidfd_lock);
    list_add(&pidfd_list, &fd->pidfd_links);
    unlock(&pidfd_lock);
    unlock(&pids_lock);"""

    replace_once(
        pidfd_c,
        old_pidfd,
        new_pidfd,
        "pid_get_task_zombie(pid)",
        "kernel/pidfd.c (zombie-safe & race-free pidfd_open)",
    )

    # 2. kernel/exit.c: fix P_ALL/P_PGID wait scanning &parent->children across threads
    exit_c = os.path.join(ish_dir, "kernel", "exit.c")
    old_wait_loop = """        list_for_each_entry(&current->group->threads, parent, group_links) {
            struct task *task;
            list_for_each_entry(&current->children, task, siblings) {"""
    new_wait_loop = """        list_for_each_entry(&current->group->threads, parent, group_links) {
            struct task *task;
            list_for_each_entry(&parent->children, task, siblings) {"""
    replace_once(
        exit_c,
        old_wait_loop,
        new_wait_loop,
        "list_for_each_entry(&parent->children, task, siblings)",
        "kernel/exit.c (multi-thread do_wait parent->children scan)",
    )
    replace_once(
        exit_c,
        "        if (exit_hook != NULL)\n            exit_hook(current, status);",
        """        if (exit_hook != NULL) {
            int process_status = leader->group->doing_group_exit
                ? leader->group->group_exit_code : leader->exit_code;
            exit_hook(leader, process_status);
        }""",
        "exit_hook(leader, process_status);",
        "kernel/exit.c (observe process exit even when a worker exits last)",
    )


def patch_poll_idle_valve(ish_dir: str) -> None:
    poll_c = os.path.join(ish_dir, "fs", "poll.c")
    old_valve = "            if (current->pid != 1 && current->group->tty == NULL) {"
    new_valve = (
        '            if (current->pid != 1 && current->group->tty == NULL &&\n'
        '                strncmp(current->comm, "agy", 3) != 0 &&\n'
        '                strncmp(current->comm, "antigravity", 11) != 0) {'
    )
    replace_once(
        poll_c,
        old_valve,
        new_valve,
        'strncmp(current->comm, "agy", 3) != 0',
        "fs/poll.c (exempt long-lived agy ACP server from 60s idle auto-kill)",
    )


def patch_futex_deadline_clock(ish_dir: str) -> None:
    # Backport from OpenMinis/ish-arm64 (GPL-3.0):
    # https://github.com/OpenMinis/ish-arm64/commit/fd92a65809ede634c2ef1e500ea7a28916c55662
    clock_selection = "clock_gettime((op & FUTEX_CLOCK_REALTIME_) ? CLOCK_REALTIME : CLOCK_MONOTONIC, &now);"
    replace_once(
        os.path.join(ish_dir, "kernel", "futex.c"),
        "        if (cmd == FUTEX_WAIT_BITSET_) {\n"
        "            // FUTEX_WAIT_BITSET uses absolute CLOCK_REALTIME timeout;\n"
        "            // convert to relative for our futex_wait implementation.\n"
        "            struct timespec now;\n"
        "            clock_gettime(CLOCK_REALTIME, &now);",
        "        if (cmd == FUTEX_WAIT_BITSET_) {\n"
        "            // Convert the absolute deadline using the caller's clock.\n"
        "            struct timespec now;\n"
        f"            {clock_selection}",
        clock_selection,
        "kernel/futex.c (respect FUTEX_WAIT_BITSET deadline clock)",
    )


def patch_exec_argument_limit(ish_dir: str) -> None:
    # Move the limit to the shared header as in OpenMinis/ish-arm64:
    # https://github.com/OpenMinis/ish-arm64/commit/bc3a9aeb0cf3c0ea8c2c5649800130941e32e60c
    definition = "#define ARGV_MAX (32 * PAGE_SIZE)"
    anchor = "int do_execve(const char *file, size_t argc, const char *argv, const char *envp);"
    replace_once(
        os.path.join(ish_dir, "kernel", "calls.h"),
        anchor,
        f"// Exec argument bytes, including each string's NUL and the final NUL.\n{definition}\n{anchor}",
        definition,
        "kernel/calls.h (share exec argument limit)",
    )
    includes_end = '#include "tools/ptraceomatic-config.h"\n\n'
    elf_comment = "// Use architecture-appropriate ELF structures"
    replace_once(
        os.path.join(ish_dir, "kernel", "exec.c"),
        includes_end + "#define ARGV_MAX 32 * PAGE_SIZE\n\n" + elf_comment,
        includes_end + elf_comment,
        includes_end + elf_comment,
        "kernel/exec.c (use shared exec argument limit)",
    )


def patch_arm64_crypto_relocations(ish_dir: str) -> None:
    # Mach-O and ELF use different syntax for an external data symbol.
    # Keep the original Apple instruction sequence and preserve the same
    # feature-flag load on Linux through the ELF GOT.
    path = os.path.join(ish_dir, "asbestos", "guest-arm64", "gadgets-aarch64", "crypto.S")
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    old = "    adrp x8, NAME(ish_host_sha512)@PAGE\n    ldrb w8, [x8, NAME(ish_host_sha512)@PAGEOFF]"
    new = "#ifdef __APPLE__\n" + old + "\n#else\n" + (
        "    adrp x8, :got:NAME(ish_host_sha512)\n"
        "    ldr x8, [x8, :got_lo12:NAME(ish_host_sha512)]\n"
        "    ldrb w8, [x8]\n#endif"
    )
    if text.count(":got_lo12:NAME(ish_host_sha512)") == 4:
        return
    if text.count(old) != 4:
        raise RuntimeError("Unexpected ARM64 SHA512 relocation source; refusing an unverified patch")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text.replace(old, new))
    print("Patched four ARM64 SHA512 feature-flag relocations for ELF")


def patch_native_linux_cli(ish_dir: str) -> None:
    # The pinned CLI is written for Darwin. Only the host-specific diagnostic
    # and memory-accounting APIs differ; preserve its Linux interpreter and
    # memory governor instead of disabling either.
    path = os.path.join(ish_dir, "main.c")
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    marker = "/* Linux native CLI portability */"
    if marker in text:
        return
    changes = [
        ("#include <mach/mach.h>\n#include <pthread.h>\n#include <sys/sysctl.h>   // [T-ish-cli-memory-governor] hw.memsize",
         marker + "\n#ifdef __APPLE__\n#include <mach/mach.h>\n#include <sys/sysctl.h>\n#else\n#include <ucontext.h>\n#endif\n#include <pthread.h>"),
        ("#if defined(__aarch64__) && defined(GUEST_ARM64)\n    // If we're inside JIT code",
         "#if defined(__APPLE__) && defined(__aarch64__) && defined(GUEST_ARM64)\n    // If we're inside JIT code"),
        ("#ifdef __aarch64__\n    len = snprintf(buf, sizeof(buf),",
         "#if defined(__APPLE__) && defined(__aarch64__)\n    len = snprintf(buf, sizeof(buf),"),
        ("    write(STDERR_FILENO, buf, len);\n#endif\n    void *bt[20];",
         """    write(STDERR_FILENO, buf, len);
#elif defined(__linux__) && defined(__aarch64__)
    len = snprintf(buf, sizeof(buf), "pc: 0x%llx\\nsp: 0x%llx\\n",
        (unsigned long long)uc->uc_mcontext.pc,
        (unsigned long long)uc->uc_mcontext.sp);
    write(STDERR_FILENO, buf, len);
#endif
    void *bt[20];"""),
        ("    task_vm_info_data_t info;", "#ifdef __APPLE__\n    task_vm_info_data_t info;"),
        ("    return (uint64_t) info.phys_footprint;\n}",
         """    return (uint64_t) info.phys_footprint;
#else
    unsigned long long total = 0, resident = 0;
    FILE *statm = fopen("/proc/self/statm", "r");
    if (!statm) return 0;
    int fields = fscanf(statm, "%llu %llu", &total, &resident);
    fclose(statm);
    long page = sysconf(_SC_PAGESIZE);
    return fields == 2 && page > 0 ? (uint64_t)resident * (uint64_t)page : 0;
#endif
}"""),
        ('    uint64_t bytes = 0;\n    size_t len = sizeof(bytes);\n    if (sysctlbyname("hw.memsize", &bytes, &len, NULL, 0) != 0)\n        return 0;\n    return bytes;',
         """#ifdef __APPLE__
    uint64_t bytes = 0;
    size_t len = sizeof(bytes);
    if (sysctlbyname("hw.memsize", &bytes, &len, NULL, 0) != 0)
        return 0;
    return bytes;
#else
    long pages = sysconf(_SC_PHYS_PAGES), page_size = sysconf(_SC_PAGESIZE);
    if (pages <= 0 || page_size <= 0) return 0;
    uint64_t bytes = (uint64_t)pages * (uint64_t)page_size;
    FILE *max = fopen("/sys/fs/cgroup/memory.max", "r");
    if (max) {
        unsigned long long cap = 0;
        if (fscanf(max, "%llu", &cap) == 1 && cap > 0 && cap < bytes)
            bytes = (uint64_t)cap;
        fclose(max);
    }
    return bytes;
#endif"""),
        ("    static char altstack[SIGSTKSZ];\n    stack_t ss = {.ss_sp = altstack, .ss_size = SIGSTKSZ};",
         """    size_t stack_size = (size_t)SIGSTKSZ;
    void *altstack = malloc(stack_size);
    if (!altstack) { perror("signal stack"); return 1; }
    stack_t ss = {.ss_sp = altstack, .ss_size = stack_size};"""),
    ]
    for old, new in changes:
        if text.count(old) != 1:
            raise RuntimeError("Unexpected CLI host source for Linux portability: " + old[:80])
        text = text.replace(old, new, 1)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    print("Patched native CLI host APIs while preserving guest memory governor")


def patch_fakefs_linux_host(ish_dir: str) -> None:
    path = os.path.join(ish_dir, "fs", "fake.c")
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    marker = "/* Native Linux host filesystem API compatibility. */"
    if marker in text:
        return
    anchor = "// TODO document database"
    helper = """/* Native Linux host filesystem API compatibility. */
#if defined(__linux__)
#define st_atimespec st_atim
#define st_mtimespec st_mtim
#define st_ctimespec st_ctim
#endif

static int fakefs_host_fd_path(int fd, char out[PATH_MAX]) {
#if defined(__APPLE__)
    return fcntl(fd, F_GETPATH, out);
#elif defined(__linux__)
    char proc_path[64];
    int length = snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d", fd);
    if (length < 0 || (size_t)length >= sizeof(proc_path)) {
        errno = EINVAL;
        return -1;
    }
    ssize_t size = readlink(proc_path, out, PATH_MAX - 1);
    if (size < 0) return -1;
    if (size == PATH_MAX - 1) {
        errno = ENAMETOOLONG;
        return -1;
    }
    out[size] = '\\0';
    if (out[0] != '/') {
        errno = EINVAL;
        return -1;
    }
    return 0;
#else
    errno = ENOTSUP;
    return -1;
#endif
}

"""
    replacements = [
        ("fcntl(root_fd, F_GETPATH, root_abs)", "fakefs_host_fd_path(root_fd, root_abs)"),
        ("fcntl(g_fakefs_mount->root_fd, F_GETPATH, fd_path)", "fakefs_host_fd_path(g_fakefs_mount->root_fd, fd_path)"),
        (anchor, helper + anchor),
    ]
    for old, new in replacements:
        if text.count(old) != 1:
            raise RuntimeError("Unexpected fakefs source: " + old)
        text = text.replace(old, new, 1)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    print("Patched native Linux stat timestamps and descriptor path lookup")


def patch_netlink_linux_host(ish_dir: str) -> None:
    # The guest protocol stays unchanged. Select native host interface
    # metadata structures only for the Linux CI host.
    path = os.path.join(ish_dir, "fs", "netlink.c")
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    if "#include <linux/if_packet.h>" in text:
        return
    changes = [
        ("#include <net/if_dl.h>\n#include <net/if_types.h>", "#if defined(__APPLE__)\n#include <net/if_dl.h>\n#include <net/if_types.h>\n#elif defined(__linux__)\n#include <linux/if_packet.h>\n#include <linux/if_link.h>\n#include <net/if_arp.h>\n#include <sys/ioctl.h>\n#endif"),
        ("        if (ifa->ifa_addr->sa_family == AF_LINK) {", "#if defined(__APPLE__)\n        if (ifa->ifa_addr->sa_family == AF_LINK) {"),
        ("        int fam = ifa->ifa_addr->sa_family;", "#elif defined(__linux__)\n        if (ifa->ifa_addr->sa_family == AF_PACKET) {\n            const struct sockaddr_ll *ll = (const struct sockaddr_ll *)(void *)ifa->ifa_addr;\n            if (ll->sll_hatype == ARPHRD_ETHER)\n                l->arphrd = ARPHRD_ETHER_L;\n            else if (ll->sll_hatype == ARPHRD_LOOPBACK)\n                l->arphrd = ARPHRD_LOOPBACK_L;\n            if (ll->sll_halen == 6) {\n                memcpy(l->lladdr, ll->sll_addr, 6);\n                l->has_lladdr = true;\n            }\n            // Match the existing read-only interface snapshot on Linux.\n            if (ifa->ifa_data != NULL) {\n                const struct rtnl_link_stats *d = ifa->ifa_data;\n                l->rx_bytes = d->rx_bytes;\n                l->rx_packets = d->rx_packets;\n                l->rx_errs = d->rx_errors;\n                l->rx_drop = d->rx_dropped;\n                l->rx_multicast = d->multicast;\n                l->tx_bytes = d->tx_bytes;\n                l->tx_packets = d->tx_packets;\n                l->tx_errs = d->tx_errors;\n                l->collisions = d->collisions;\n            }\n            int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);\n            if (fd >= 0) {\n                struct ifreq req = {0};\n                strncpy(req.ifr_name, ifa->ifa_name, sizeof(req.ifr_name) - 1);\n                if (ioctl(fd, SIOCGIFMTU, &req) == 0 && req.ifr_mtu > 0)\n                    l->mtu = (uint32_t)req.ifr_mtu;\n                close(fd);\n            }\n            continue;\n        }\n#endif\n        int fam = ifa->ifa_addr->sa_family;"),
        ("#include <sys/types.h>", "#include <sys/types.h>\n#include <unistd.h>"),
        ("            if (link_local)\n                a->local[2] = a->local[3] = 0;", "#if defined(__APPLE__)\n            if (link_local)\n                a->local[2] = a->local[3] = 0;\n#endif"),
        ("                size_t off = offsetof(struct sockaddr_in6, sin6_addr);\n                if (m->sin6_len < off + 16)\n                    have = m->sin6_len > off ? m->sin6_len - off : 0;", "#if defined(__APPLE__)\n                size_t off = offsetof(struct sockaddr_in6, sin6_addr);\n                if (m->sin6_len < off + 16)\n                    have = m->sin6_len > off ? m->sin6_len - off : 0;\n#endif"),
    ]
    for old, new in changes:
        if text.count(old) != 1:
            raise RuntimeError("Unexpected netlink host source: " + old[:80])
        text = text.replace(old, new, 1)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    print("Patched Linux host interface metadata compatibility")


def main() -> None:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <path-to-deps/ish>", file=sys.stderr)
        sys.exit(2)
    ish_dir = sys.argv[1]
    patch_uname(ish_dir)
    patch_gen_c(ish_dir)
    patch_sock_scm_rights(ish_dir)
    patch_pty_tty(ish_dir)
    patch_pidfd_and_wait(ish_dir)
    patch_poll_idle_valve(ish_dir)
    patch_futex_deadline_clock(ish_dir)
    patch_exec_argument_limit(ish_dir)
    patch_arm64_crypto_relocations(ish_dir)
    patch_native_linux_cli(ish_dir)
    patch_fakefs_linux_host(ish_dir)
    patch_netlink_linux_host(ish_dir)


if __name__ == "__main__":
    main()
