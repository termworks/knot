const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const strip = b.option(bool, "strip", "Strip debug symbols from the knot binary") orelse false;
    const version = b.option([]const u8, "version", "The version to report") orelse "0.1.0-dev";

    const options = b.addOptions();
    options.addOption([]const u8, "version", version);

    const libsafe_mod = b.dependency("libsafe", .{ .target = target, .optimize = optimize }).module("libsafe");
    const libfast_mod = b.dependency("libfast", .{ .target = target, .optimize = optimize }).module("libfast");
    const libself_mod = b.dependency("libself", .{ .target = target, .optimize = optimize }).module("libself");
    const libmesh_mod = b.dependency("libmesh", .{ .target = target, .optimize = optimize }).module("libmesh");
    const libdice_mod = b.dependency("libdice", .{ .target = target, .optimize = optimize }).module("libdice");
    const liblink_mod = b.dependency("liblink", .{ .target = target, .optimize = optimize }).module("liblink");
    const libvoid_mod = b.dependency("libvoid", .{ .target = target, .optimize = optimize }).module("libvoid");
    const libflux_mod = b.dependency("libflux", .{ .target = target, .optimize = optimize }).module("libflux");
    const libvine_mod = b.dependency("libvine", .{ .target = target, .optimize = optimize }).module("libvine");
    const zlua_mod = b.dependency("ziglua", .{ .target = target, .optimize = optimize }).module("zlua");

    const addDeps = struct {
        fn apply(
            mod: *std.Build.Module,
            opts: *std.Build.Step.Options,
            libsafe: *std.Build.Module,
            libfast: *std.Build.Module,
            libself: *std.Build.Module,
            libmesh: *std.Build.Module,
            libdice: *std.Build.Module,
            liblink: *std.Build.Module,
            libvoid: *std.Build.Module,
            libflux: *std.Build.Module,
            libvine: *std.Build.Module,
            zlua: *std.Build.Module,
        ) void {
            mod.addOptions("build_options", opts);
            mod.addImport("libsafe", libsafe);
            mod.addImport("libfast", libfast);
            mod.addImport("libself", libself);
            mod.addImport("libmesh", libmesh);
            mod.addImport("libdice", libdice);
            mod.addImport("liblink", liblink);
            mod.addImport("libvoid", libvoid);
            mod.addImport("libflux", libflux);
            mod.addImport("libvine", libvine);
            mod.addImport("zlua", zlua);
        }
    }.apply;

    const exe_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .strip = strip,
    });
    addDeps(exe_mod, options, libsafe_mod, libfast_mod, libself_mod, libmesh_mod, libdice_mod, liblink_mod, libvoid_mod, libflux_mod, libvine_mod, zlua_mod);

    const exe = b.addExecutable(.{
        .name = "knot",
        .root_module = exe_mod,
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();
    const run_step = b.step("run", "Run knot");
    run_step.dependOn(&run_cmd.step);

    const test_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    addDeps(test_mod, options, libsafe_mod, libfast_mod, libself_mod, libmesh_mod, libdice_mod, liblink_mod, libvoid_mod, libflux_mod, libvine_mod, zlua_mod);

    const unit_tests = b.addTest(.{
        .root_module = test_mod,
    });
    const run_unit_tests = b.addRunArtifact(unit_tests);
    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_unit_tests.step);
}
