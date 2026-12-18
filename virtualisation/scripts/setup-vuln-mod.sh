#!/usr/bin/env bash
# Baut und laedt einen WINZIGEN, absichtlich verwundbaren Kernel-Treiber als
# zuverlaessiges KASAN-Ziel und legt /dev/kvr-vuln an. NUR in einer isolierten VM!
#
# Der Treiber stellt zwei ioctls bereit, die vom Fuzzer gesteuert werden:
#   KVR_VULN_OOB (0x4b01): kmalloc(64) + copy_from_user(len) -> slab-out-of-bounds
#                          Write, sobald len > 64 (len kommt aus den ersten 4
#                          Payload-Bytes). KASAN meldet den Zugriff.
#   KVR_VULN_UAF (0x4b02): kmalloc(64); kfree; dann Schreibzugriff -> use-after-free.
#
# Laeuft gegen den AKTUELL laufenden Kernel (uname -r). Fuer echte KASAN-Funde
# muss dieser Kernel mit CONFIG_KASAN gebaut sein (siehe build-kasan-kernel.sh);
# auf einem Standard-Kernel laedt der Treiber zwar, aber Fehler werden nicht
# zuverlaessig erkannt.
set -eux

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y build-essential "linux-headers-$(uname -r)"

SRC=/opt/kvr-vuln
mkdir -p "$SRC"

cat > "$SRC/kvr_vuln.c" <<'CSRC'
// SPDX-License-Identifier: GPL-2.0
// Absichtlich verwundbarer Uebungstreiber fuer kvr. NUR im Testlabor!
#include <linux/module.h>
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#define KVR_VULN_OOB _IO('K', 1)   // = 0x4b01
#define KVR_VULN_UAF _IO('K', 2)   // = 0x4b02
#define OBJ_SIZE 64
#define MAX_LEN  4096

static long kvr_vuln_ioctl(struct file *f, unsigned int cmd, unsigned long arg)
{
	void __user *uarg = (void __user *)arg;
	char *buf;
	u32 len = 0;

	switch (cmd) {
	case KVR_VULN_OOB:
		/* Erste 4 Bytes der Eingabe = gewuenschte Laenge. */
		if (copy_from_user(&len, uarg, sizeof(len)))
			return -EFAULT;
		if (len > MAX_LEN)
			len = MAX_LEN;
		buf = kmalloc(OBJ_SIZE, GFP_KERNEL);
		if (!buf)
			return -ENOMEM;
		/* VERWUNDBAR: len kann > OBJ_SIZE sein -> slab-out-of-bounds Write.
		 * KASAN meldet den Zugriff jenseits des 64-Byte-Objekts. */
		if (copy_from_user(buf, uarg + sizeof(len), len)) {
			kfree(buf);
			return -EFAULT;
		}
		kfree(buf);
		return 0;

	case KVR_VULN_UAF:
		buf = kmalloc(OBJ_SIZE, GFP_KERNEL);
		if (!buf)
			return -ENOMEM;
		kfree(buf);
		/* VERWUNDBAR: Schreibzugriff nach free -> use-after-free (KASAN). */
		if (copy_from_user(buf, uarg, 8))
			return -EFAULT;
		return 0;

	default:
		return -ENOTTY;
	}
}

static const struct file_operations kvr_vuln_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = kvr_vuln_ioctl,
	.compat_ioctl = kvr_vuln_ioctl,
};

static struct miscdevice kvr_vuln_dev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "kvr-vuln",
	.fops = &kvr_vuln_fops,
	.mode = 0666,
};

static int __init kvr_vuln_init(void)
{
	pr_warn("kvr_vuln: ABSICHTLICH verwundbarer Treiber geladen (nur Testlabor!)\n");
	return misc_register(&kvr_vuln_dev);
}

static void __exit kvr_vuln_exit(void)
{
	misc_deregister(&kvr_vuln_dev);
}

module_init(kvr_vuln_init);
module_exit(kvr_vuln_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("kvr absichtlich verwundbarer Uebungstreiber (KASAN-Ziel)");
CSRC

cat > "$SRC/Makefile" <<'MK'
obj-m += kvr_vuln.o
KDIR ?= /lib/modules/$(shell uname -r)/build
all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules
clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
MK

make -C "$SRC"
rmmod kvr_vuln 2>/dev/null || true
insmod "$SRC/kvr_vuln.ko"
ls -l /dev/kvr-vuln

echo "[*] KASAN aktiv?  $(grep -q '^CONFIG_KASAN=y' "/boot/config-$(uname -r)" 2>/dev/null && echo ja || echo NEIN)"
echo "[*] KCOV vorhanden? $([ -e /sys/kernel/debug/kcov ] && echo ja || echo NEIN)"
echo "[*] Treiber bereit: /dev/kvr-vuln (ioctls 0x4b01 OOB, 0x4b02 UAF)"
