use std::num::NonZeroU64;
use std::os::fd::BorrowedFd;

use super::{
	KERNEL_BOOT_ID_BYTES, ProcMounts, ProcessCrashEnvironment, ProcessCrashProfileError,
	check_kernel, mount, parse_boot_id, proc_error,
};

/// Checks the approved runtime constraints against the parent's own held roles.
/// The explicit kernel and mount checks are necessary substrate observations,
/// independently of the runtime eligibility of any ordinary child.
pub(in crate::linux) fn check_parent_role_mounts(
	roles: &[BorrowedFd<'_>],
	expected: ProcessCrashEnvironment,
	ordinary_mount: NonZeroU64,
) -> Result<(), ProcessCrashProfileError> {
	use ProcessCrashProfileError as Error;

	if !cfg!(target_arch = "aarch64") {
		return Err(Error::UnsupportedKernel);
	}
	let proc = ProcMounts::open().map_err(proc_error)?;
	check_kernel(&proc)?;
	let boot_id = parse_boot_id(
		&proc
			.root_file(c"sys/kernel/random/boot_id", KERNEL_BOOT_ID_BYTES)
			.map_err(proc_error)?,
	)
	.ok_or(Error::UnsupportedProc)?;
	if boot_id != expected.boot_id
		|| proc.namespace_id().map_err(proc_error)? != expected.mount_namespace
	{
		return Err(Error::EnvironmentChanged);
	}
	let first = roles.first().ok_or(Error::UnsupportedMount)?;
	let selected = mount::observe(first)?;
	if selected.id != ordinary_mount.get()
		|| selected.unique_id != expected.unique_mount
		|| selected.device != expected.device
	{
		return Err(Error::UnsupportedMount);
	}
	let mountinfo = proc.mount_table().map_err(proc_error)?;
	if !mountinfo
		.record(selected.id)
		.is_some_and(|record| mount::is_fixture_mount(&record, selected))
	{
		return Err(Error::UnsupportedMount);
	}
	for &role in roles {
		if mount::observe(role)? != selected {
			return Err(Error::UnsupportedMount);
		}
	}
	if proc.namespace_id().map_err(proc_error)? != expected.mount_namespace {
		return Err(Error::EnvironmentChanged);
	}
	Ok(())
}
