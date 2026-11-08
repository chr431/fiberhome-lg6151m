/* dfdsmc.c -- U-AU: probe the MediaTek DFD facility through its SMC interface.
 * read-only by default; the only write is an idempotent write-back of the value
 * just read from DFD_INTERNAL_CTL, which is what distinguishes "DFD is compiled
 * into this ATF" (returns 0) from "not supported" (returns an error code).
 *
 * SMC: MTK_SIP_KERNEL_DFD_AARCH64 = 0xC6000205
 *   a1 = 0x99716150 SETUP | 0x99716151 READ(off) | 0x99716152 WRITE(off,val)
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/arm-smccc.h>

#define DFD_SIP   0xC6000205UL
#define DFD_SETUP 0x99716150UL
#define DFD_READ  0x99716151UL
#define DFD_WRITE 0x99716152UL

static void rd(const char *tag, unsigned long off)
{
    struct arm_smccc_res r;
    arm_smccc_smc(DFD_SIP, DFD_READ, off, 0, 0, 0, 0, 0, &r);
    pr_info("dfdsmc: READ  %-8s off=%#04lx -> a0=%#lx a1=%#lx a2=%#lx a3=%#lx\n",
            tag, off, r.a0, r.a1, r.a2, r.a3);
}

static long wr(unsigned long off, unsigned long val)
{
    struct arm_smccc_res r;
    arm_smccc_smc(DFD_SIP, DFD_WRITE, off, val, 0, 0, 0, 0, &r);
    pr_info("dfdsmc: WRITE off=%#04lx val=%#lx -> a0=%#lx a1=%#lx\n", off, val, r.a0, r.a1);
    return (long)r.a0;
}

static int __init d_init(void)
{
    struct arm_smccc_res r;
    unsigned long v;

    pr_info("dfdsmc: probing MTK DFD via SMC %#lx\n", (unsigned long)DFD_SIP);

    /* positive control: MTK_SIP_EMIDBG_CONTROL, sub-op 4 (EMIDBG_DUMP) is an
     * upstream stub that returns SUCCESS.  If THIS returns non-zero too, the
     * SMC path itself is broken and the DFD result below means nothing. */
    arm_smccc_smc(0xC600050BUL, 4, 0, 0, 0, 0, 0, 0, &r);
    pr_info("dfdsmc: CONTROL EMIDBG_DUMP(sub 4) -> a0=%#lx a1=%#lx\n", r.a0, r.a1);
    arm_smccc_smc(0xC6000415UL, 0, 0, 0, 0, 0, 0, 0, &r);
    pr_info("dfdsmc: CONTROL BL_EMIMPU_CONTROL -> a0=%#lx a1=%#lx\n", r.a0, r.a1);
    /* PSCI_VERSION through the SMC conduit: proves the instruction path itself
     * works.  Expected 0x00010001..0x00010003; a -1 here means SMC is not the
     * conduit on this box and every MTK SIP result above is meaningless. */
    arm_smccc_smc(0x84000000UL, 0, 0, 0, 0, 0, 0, 0, &r);
    pr_info("dfdsmc: CONTROL PSCI_VERSION -> a0=%#lx\n", r.a0);
    /* same MTK IDs without the AArch64 CC bit (some vendor ATFs ignore it) */
    arm_smccc_smc(0xC200050BUL, 4, 0, 0, 0, 0, 0, 0, &r);
    pr_info("dfdsmc: CONTROL EMIDBG(a32 id) -> a0=%#lx\n", r.a0);
    arm_smccc_smc(0xC2000205UL, 0x99716151UL, 0, 0, 0, 0, 0, 0, &r);
    pr_info("dfdsmc: CONTROL DFD(a32 id,READ0) -> a0=%#lx\n", r.a0);

    /* 1. a sub-command that cannot succeed if DFD is absent: SETUP with a null base */
    arm_smccc_smc(DFD_SIP, DFD_SETUP, 0, 0, 0, 0, 0, 0, &r);
    pr_info("dfdsmc: SETUP(0,0,0) -> a0=%#lx a1=%#lx a2=%#lx\n", r.a0, r.a1, r.a2);

    /* 2. read the control registers inside the 0x200 window */
    rd("CTL",   0x00);
    rd("V30CTL",0x48);
    rd("V30BASE",0x4c);
    rd("V35EN", 0x68);
    rd("HWMASK",0xbc);

    /* 3. idempotent write-back discriminator */
    arm_smccc_smc(DFD_SIP, DFD_READ, 0x00, 0, 0, 0, 0, 0, &r);
    v = r.a0;
    pr_info("dfdsmc: read-back CTL=%#lx ; now writing the SAME value\n", v);
    (void)wr(0x00, v);
    rd("CTLafter", 0x00);
    return 0;
}
static void __exit d_exit(void) { pr_info("dfdsmc: unloaded\n"); }
module_init(d_init);
module_exit(d_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("U-AU DFD SMC probe");

/* --- modpost-equivalent (normally generated as <mod>.mod.c by kbuild) --- */
MODULE_INFO(vermagic, "5.15.134 SMP mod_unload aarch64");
MODULE_INFO(name, KBUILD_MODNAME);

__visible struct module __this_module
__section(".gnu.linkonce.this_module") = {
	.name = KBUILD_MODNAME,
	.init = init_module,
#ifdef CONFIG_MODULE_UNLOAD
	.exit = cleanup_module,
#endif
	.arch = MODULE_ARCH_INIT,
};

/* arm64 vendor loader requires shipped .plt/.init.plt sections */
static const u64 __plt_entries[16] __section(".plt") __attribute__((used)) = {0};
static const u64 __init_plt_entries[8] __section(".init.plt") __attribute__((used)) = {0};
MODULE_DESCRIPTION("U-AU DFD SMC probe");
