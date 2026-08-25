//! Linux hidraw transport: /sys probe for a BitBox02 (VID 03eb / PID 2403) or
//! a Ledger (VID 2c97), report-descriptor check to pick the wallet interface
//! (vendor usage page 0xffff for BitBox, 0xffa0 for Ledger — both devices also
//! expose other HID interfaces), then raw 64-byte report IO.

const std = @import("std");
const Io = std.Io;
const linux = std.os.linux;
const u2f = @import("u2f.zig");
const transport = @import("transport.zig");
const link_mod = @import("link.zig");

const bitbox_hid_id = "HID_ID=0003:000003EB:00002403";
const ledger_hid_id = "HID_ID=0003:00002C97:";
const max_probe = 64;

// linux _IOR('H', nr, size): dir=read (2) << 30 | size << 16 | 'H' << 8 | nr
const HIDIOCGRDESCSIZE: u32 = 0x80044801;
const HIDIOCGRDESC: u32 = 0x90044802;

const HidrawReportDescriptor = extern struct {
    size: u32,
    value: [4096]u8,
};

pub const Found = struct {
    dev: HidRaw,
    kind: link_mod.DeviceKind,
};

pub const HidRaw = struct {
    io: Io,
    file: Io.File,

    pub fn open(io: Io, path: []const u8) !HidRaw {
        return .{ .io = io, .file = try Io.Dir.openFileAbsolute(io, path, .{ .mode = .read_write }) };
    }

    /// Probe /dev/hidraw0..N for a supported wallet interface.
    pub fn openAuto(io: Io) !Found {
        for (0..max_probe) |index| {
            var path_buf: [64]u8 = undefined;
            var content: [2048]u8 = undefined;

            const uevent_path = std.fmt.bufPrint(
                &path_buf,
                "/sys/class/hidraw/hidraw{d}/device/uevent",
                .{index},
            ) catch continue;
            const uevent = Io.Dir.cwd().readFile(io, uevent_path, &content) catch continue;
            const expected: link_mod.DeviceKind = if (std.mem.find(u8, uevent, bitbox_hid_id) != null)
                .bitbox
            else if (std.mem.find(u8, uevent, ledger_hid_id) != null)
                .ledger
            else
                continue;

            const dev_path = std.fmt.bufPrint(&path_buf, "/dev/hidraw{d}", .{index}) catch continue;
            const dev = HidRaw.open(io, dev_path) catch continue;
            if (dev.sniffKind() catch null) |kind| {
                if (kind == expected) return .{ .dev = dev, .kind = kind };
            }
            dev.close();
        }
        return error.NoDeviceFound;
    }

    pub fn close(self: HidRaw) void {
        self.file.close(self.io);
    }

    /// Identify the wallet interface by the report descriptor's leading vendor
    /// usage page: `06 ff ff` (BitBox HWW) or `06 a0 ff` (Ledger).
    pub fn sniffKind(self: HidRaw) !link_mod.DeviceKind {
        var size: c_int = 0;
        if (linux.errno(linux.ioctl(self.file.handle, HIDIOCGRDESCSIZE, @intFromPtr(&size))) != .SUCCESS)
            return error.IoctlFailed;
        var desc = HidrawReportDescriptor{ .size = @intCast(size), .value = undefined };
        if (linux.errno(linux.ioctl(self.file.handle, HIDIOCGRDESC, @intFromPtr(&desc))) != .SUCCESS)
            return error.IoctlFailed;
        if (desc.size < 3 or desc.value[0] != 0x06) return error.UnknownDevice;
        if (desc.value[1] == 0xff and desc.value[2] == 0xff) return .bitbox;
        if (desc.value[1] == 0xa0 and desc.value[2] == 0xff) return .ledger;
        return error.UnknownDevice;
    }

    pub fn transportIface(self: *HidRaw) transport.Transport {
        return .{ .ctx = self, .writeFrameFn = writeFrame, .readFrameFn = readFrame };
    }

    fn writeFrame(ctx: *anyopaque, frame: *const [u2f.frame_len]u8) anyerror!void {
        const self: *HidRaw = @ptrCast(@alignCast(ctx));
        // hidraw expects the report number first; 0x00 for unnumbered reports.
        var buf: [1 + u2f.frame_len]u8 = undefined;
        buf[0] = 0x00;
        @memcpy(buf[1..], frame);
        try transport.writeAllFd(self.file.handle, &buf);
    }

    fn readFrame(ctx: *anyopaque, frame: *[u2f.frame_len]u8) anyerror!void {
        const self: *HidRaw = @ptrCast(@alignCast(ctx));
        // A hidraw read returns exactly one input report, without a report number.
        const n = try std.posix.read(self.file.handle, frame);
        if (n != u2f.frame_len) return error.ShortHidReport;
    }
};
