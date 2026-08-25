//! Linux hidraw transport for a real BitBox02: /sys probe for VID 03eb / PID
//! 2403, report-descriptor check to pick the firmware (HWW, usage page 0xffff)
//! interface over the FIDO one (0xf1d0), then raw 64-byte report IO.

const std = @import("std");
const Io = std.Io;
const linux = std.os.linux;
const u2f = @import("u2f.zig");
const transport = @import("transport.zig");

const hid_id_match = "HID_ID=0003:000003EB:00002403";

// linux _IOR('H', nr, size): dir=read (2) << 30 | size << 16 | 'H' << 8 | nr
const HIDIOCGRDESCSIZE: u32 = 0x80044801;
const HIDIOCGRDESC: u32 = 0x90044802;

const HidrawReportDescriptor = extern struct {
    size: u32,
    value: [4096]u8,
};

pub const HidRaw = struct {
    io: Io,
    file: Io.File,

    pub fn open(io: Io, path: []const u8) !HidRaw {
        return .{ .io = io, .file = try Io.Dir.openFileAbsolute(io, path, .{ .mode = .read_write }) };
    }

    /// Probe /dev/hidraw0..N for the BitBox02 firmware interface.
    pub fn openAuto(io: Io) !HidRaw {
        for (0..64) |index| {
            var path_buf: [64]u8 = undefined;
            var content: [2048]u8 = undefined;

            const uevent_path = std.fmt.bufPrint(
                &path_buf,
                "/sys/class/hidraw/hidraw{d}/device/uevent",
                .{index},
            ) catch continue;
            const uevent = Io.Dir.cwd().readFile(io, uevent_path, &content) catch continue;
            if (std.mem.find(u8, uevent, hid_id_match) == null) continue;

            const dev_path = std.fmt.bufPrint(&path_buf, "/dev/hidraw{d}", .{index}) catch continue;
            const dev = HidRaw.open(io, dev_path) catch continue;
            if (dev.isHww() catch false) return dev;
            dev.close();
        }
        return error.NoBitBoxFound;
    }

    pub fn close(self: HidRaw) void {
        self.file.close(self.io);
    }

    /// True when the report descriptor starts with the vendor usage page
    /// 0xffff (`06 ff ff`) of the firmware interface.
    fn isHww(self: HidRaw) !bool {
        var size: c_int = 0;
        if (linux.errno(linux.ioctl(self.file.handle, HIDIOCGRDESCSIZE, @intFromPtr(&size))) != .SUCCESS)
            return error.IoctlFailed;
        var desc = HidrawReportDescriptor{ .size = @intCast(size), .value = undefined };
        if (linux.errno(linux.ioctl(self.file.handle, HIDIOCGRDESC, @intFromPtr(&desc))) != .SUCCESS)
            return error.IoctlFailed;
        return desc.size >= 3 and desc.value[0] == 0x06 and desc.value[1] == 0xff and desc.value[2] == 0xff;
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
