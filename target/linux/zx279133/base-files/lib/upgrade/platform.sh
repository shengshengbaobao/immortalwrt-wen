RAMFS_COPY_BIN='nandwrite flash_erase ubiattach ubidetach ubiformat ubimkvol ubirmvol ubirsvol ubiupdatevol ubiblock'

REQUIRE_IMAGE_METADATA=1

# SPI-NAND boards (G7611V2 / G7615AV5): kernel lives in an UBI volume on
# "kernel2", so nand.sh must not write a bare kernel MTD partition.
CI_UBIPART="kernel2"
CI_KERNPART="kernel"
CI_ROOTPART="rootfs"
CI_SKIP_KERNEL_MTD=1

platform_check_image() {
	[ "$#" -gt 1 ] && return 1
	return 0
}

platform_do_upgrade() {
	local board=$(board_name)

	case "$board" in
	star,sg350h)
		# Parallel NAND + concatenated UBI layout: the pure FIT kernel is
		# written to the bare "kernel1" MTD partition, while rootfs and
		# rootfs_data are UBI volumes on the "ubi" concat device.
		CI_UBIPART="ubi"
		CI_KERNPART="kernel1"
		CI_ROOTPART="rootfs"
		CI_SKIP_KERNEL_MTD=
		nand_do_upgrade "$1"
		;;
	*)
		nand_do_upgrade "$1"
		;;
	esac
}
