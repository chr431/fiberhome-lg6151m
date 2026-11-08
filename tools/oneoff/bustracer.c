/* bustracer.c -- U-AV: read the MediaTek bus tracer (mediatek,bus_tracer-v1)
 * which the device tree declares with num_tracer=3 and enabled_tracer=<1 1 1>
 * but which has NO driver bound.  Read-only: maps the two reg windows and
 * dumps the control block plus the AR/AW track arrays.
 *
 * Layout taken from the MT6761 systracker tree (v1):
 *   0x000 BUS_DBG_CON   0x004 TIMER_CON0   0x008 TIMER_CON1
 *   0x100 AR_TRACK_L/H(n) = 0x100+8n / 0x104+8n   (8 entries)
 *   0x180 AR_TRANS_TID(n) = 0x180+4n
 *   0x200 AW_TRACK_L/H(n) = 0x200+8n / 0x204+8n
 *   0x280 AW_TRANS_TID(n) = 0x280+4n
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/io.h>

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("U-AV bus tracer reader");

static void dump_block(const char *tag, unsigned long pa, unsigned long len)
{
    void __iomem *b = ioremap(pa, len);
    int i;

    if (!b) { pr_info("bustracer: ioremap %s @%#lx failed\n", tag, pa); return; }
    pr_info("bustracer: === %s @%#lx len=%#lx ===\n", tag, pa, len);
    for (i = 0; i < 0x20; i += 4)
        pr_info("bustracer: %s +%#04x = %#010x\n", tag, i, readl(b + i));
    for (i = 0; i < 8; i++) {
        u32 lo = readl(b + 0x100 + 8 * i), hi = readl(b + 0x104 + 8 * i);
        u32 t  = readl(b + 0x180 + 4 * i);
        pr_info("bustracer: %s AR[%d] lo=%#010x hi=%#010x tid=%#010x\n", tag, i, lo, hi, t);
    }
    for (i = 0; i < 8; i++) {
        u32 lo = readl(b + 0x200 + 8 * i), hi = readl(b + 0x204 + 8 * i);
        u32 t  = readl(b + 0x280 + 4 * i);
        pr_info("bustracer: %s AW[%d] lo=%#010x hi=%#010x tid=%#010x\n", tag, i, lo, hi, t);
    }
    iounmap(b);
}

static int __init bt_init(void)
{
    pr_info("bustracer: reading mediatek,bus_tracer-v1 (num_tracer=3, enabled=<1 1 1>)\n");
    dump_block("TR0", 0x0d040000UL, 0x100);
    dump_block("TR1", 0x0d01a000UL, 0x1000);
    return 0;
}
static void __exit bt_exit(void) { pr_info("bustracer: unloaded\n"); }
module_init(bt_init);
module_exit(bt_exit);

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
static const u64 __plt_entries[16] __section(".plt") __attribute__((used)) = {0};
static const u64 __init_plt_entries[8] __section(".init.plt") __attribute__((used)) = {0};
