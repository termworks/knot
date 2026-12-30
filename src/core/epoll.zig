const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const compat = @import("compat.zig");

/// Delta-synced Linux epoll reactor with zero heap allocation in steady state.
pub const EpollReactor = struct {
    pub const MAX_WATCHED: usize = 512;

    const Slot = struct {
        fd: posix.fd_t = -1,
        events: u32 = 0,
        gen: u64 = 0,
    };

    epfd: posix.fd_t,
    slots: [MAX_WATCHED]Slot = @splat(.{}),
    count: usize = 0,
    gen: u64 = 0,

    pub fn init() !EpollReactor {
        const rc = linux.epoll_create1(linux.EPOLL.CLOEXEC);
        if (linux.errno(rc) != .SUCCESS) return error.EpollCreateFailed;
        return .{ .epfd = @intCast(rc) };
    }

    pub fn deinit(self: *EpollReactor) void {
        if (self.epfd >= 0) {
            compat.closeFd(self.epfd);
            self.epfd = -1;
        }
    }

    pub fn beginSync(self: *EpollReactor) void {
        self.gen +%= 1;
        if (self.gen == 0) self.gen = 1;
    }

    pub fn watch(self: *EpollReactor, fd: posix.fd_t, want_read: bool, want_write: bool) void {
        if (fd < 0 or self.epfd < 0) return;
        if (!want_read and !want_write) return;
        const ev_mask: u32 = (if (want_read) @as(u32, linux.EPOLL.IN) else @as(u32, 0)) |
            (if (want_write) @as(u32, linux.EPOLL.OUT) else @as(u32, 0));
        for (self.slots[0..self.count]) |*s| {
            if (s.fd == fd) {
                const new_mask: u32 = if (s.gen == self.gen) (s.events | ev_mask) else ev_mask;
                s.gen = self.gen;
                var ev: linux.epoll_event = .{ .events = new_mask, .data = .{ .fd = fd } };
                const mod_rc = linux.epoll_ctl(self.epfd, linux.EPOLL.CTL_MOD, fd, &ev);
                if (linux.errno(mod_rc) == .SUCCESS) {
                    s.events = new_mask;
                } else {
                    const add_rc = linux.epoll_ctl(self.epfd, linux.EPOLL.CTL_ADD, fd, &ev);
                    if (linux.errno(add_rc) == .SUCCESS) {
                        s.events = new_mask;
                    }
                }
                return;
            }
        }
        if (self.count >= MAX_WATCHED) return;
        var ev: linux.epoll_event = .{ .events = ev_mask, .data = .{ .fd = fd } };
        const rc = linux.epoll_ctl(self.epfd, linux.EPOLL.CTL_ADD, fd, &ev);
        const e = linux.errno(rc);
        if (e == .SUCCESS or e == .EXIST) {
            if (e == .EXIST) _ = linux.epoll_ctl(self.epfd, linux.EPOLL.CTL_MOD, fd, &ev);
            self.slots[self.count] = .{ .fd = fd, .events = ev_mask, .gen = self.gen };
            self.count += 1;
        }
    }

    pub fn endSync(self: *EpollReactor) void {
        var i: usize = 0;
        while (i < self.count) {
            if (self.slots[i].gen != self.gen) {
                _ = linux.epoll_ctl(self.epfd, linux.EPOLL.CTL_DEL, self.slots[i].fd, null);
                self.count -= 1;
                self.slots[i] = self.slots[self.count];
            } else {
                i += 1;
            }
        }
    }

    pub fn wait(self: *EpollReactor, timeout_ms: i32) usize {
        if (self.epfd < 0) return 0;
        var events: [64]linux.epoll_event = undefined;
        const rc = linux.epoll_wait(self.epfd, &events, events.len, timeout_ms);
        if (linux.errno(rc) != .SUCCESS) return 0;
        return rc;
    }
};

/// Non-blocking Linux NETLINK_ROUTE watcher for instant Wi-Fi/5G/route roaming detection.
pub const NetlinkWatcher = struct {
    const NETLINK_ROUTE: u32 = 0;
    const RTMGRP_LINK: u32 = 0x01;
    const RTMGRP_IPV4_IFADDR: u32 = 0x10;
    const RTMGRP_IPV4_ROUTE: u32 = 0x40;

    const SockaddrNl = extern struct {
        nl_family: u16,
        nl_pad: u16 = 0,
        nl_pid: u32 = 0,
        nl_groups: u32 = 0,
    };

    fd: posix.fd_t = -1,

    pub fn init() NetlinkWatcher {
        const rc = linux.socket(posix.AF.NETLINK, posix.SOCK.RAW | posix.SOCK.NONBLOCK | posix.SOCK.CLOEXEC, NETLINK_ROUTE);
        if (linux.errno(rc) != .SUCCESS) return .{ .fd = -1 };
        const fd: posix.fd_t = @intCast(rc);
        var addr: SockaddrNl = .{
            .nl_family = posix.AF.NETLINK,
            .nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE,
        };
        const brc = linux.bind(fd, @ptrCast(&addr), @sizeOf(SockaddrNl));
        if (linux.errno(brc) != .SUCCESS) {
            compat.closeFd(fd);
            return .{ .fd = -1 };
        }
        return .{ .fd = fd };
    }

    pub fn deinit(self: *NetlinkWatcher) void {
        if (self.fd >= 0) {
            compat.closeFd(self.fd);
            self.fd = -1;
        }
    }

    /// Drain pending netlink messages; returns true if any link/addr/route change occurred.
    pub fn drainChanged(self: *NetlinkWatcher) bool {
        if (self.fd < 0) return false;
        var buf: [4096]u8 = undefined;
        var changed = false;
        var rounds: usize = 0;
        while (rounds < 16) : (rounds += 1) {
            const rc = linux.recvfrom(self.fd, &buf, buf.len, posix.MSG.DONTWAIT, null, null);
            const e = linux.errno(rc);
            if (e == .AGAIN or e == .INTR) break;
            if (e != .SUCCESS or rc == 0) break;
            changed = true;
        }
        return changed;
    }
};

test "EpollReactor wakes immediately on readable pipe and prunes removed fds" {
    var reactor = try EpollReactor.init();
    defer reactor.deinit();

    var fds: [2]i32 = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true, .NONBLOCK = true })));
    defer {
        compat.closeFd(fds[0]);
        compat.closeFd(fds[1]);
    }

    reactor.beginSync();
    reactor.watch(fds[0], true, false);
    reactor.endSync();
    try std.testing.expectEqual(@as(usize, 1), reactor.count);
    try std.testing.expectEqual(@as(usize, 0), reactor.wait(1));

    const msg = "x";
    _ = linux.write(fds[1], msg.ptr, 1);
    try std.testing.expect(reactor.wait(50) >= 1);

    reactor.beginSync();
    reactor.endSync();
    try std.testing.expectEqual(@as(usize, 0), reactor.count);
}
