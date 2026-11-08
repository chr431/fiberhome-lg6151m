/* vapa.c -- U-AW: translate a user VA of a running task to its physical
 * address, so the "fixed physical target vs address-space-aware write"
 * question can be answered for the writer's deposit sites.
 * usage: insmod vapa.ko pid=<pid> va=<hex>
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/mm.h>
#include <linux/pid.h>

static int pid;
static char *va_str = "";
module_param(pid, int, 0);
module_param(va_str, charp, 0);

static int __init vapa_init(void)
{
    struct task_struct *t;
    struct mm_struct *mm;
    struct page *page = NULL;
    unsigned long va = 0, pa;
    long rc;

    if (!pid || !va_str || !*va_str) { pr_info("vapa: need pid= and va=\n"); return -EINVAL; }
    if (kstrtoul(va_str, 16, &va)) { pr_info("vapa: bad va '%s'\n", va_str); return -EINVAL; }

    rcu_read_lock();
    t = pid_task(find_vpid(pid), PIDTYPE_PID);
    if (t) get_task_struct(t);
    rcu_read_unlock();
    if (!t) { pr_info("vapa: no task %d\n", pid); return -ESRCH; }

    mm = get_task_mm(t);
    if (!mm) { pr_info("vapa: task %d has no mm\n", pid); put_task_struct(t); return -EINVAL; }

    /* 5.15: get_user_pages_remote(mm, start, nr, gup_flags, pages, vmas, locked) */
    rc = get_user_pages_remote(mm, va & PAGE_MASK, 1, FOLL_GET, &page, NULL, NULL);
    if (rc <= 0 || !page) {
        pr_info("vapa: GUP failed for %d va=%#lx rc=%ld\n", pid, va, rc);
        mmput(mm); put_task_struct(t); return -EFAULT;
    }
    pa = page_to_phys(page);
    pr_info("vapa: pid=%d va=%#lx -> pfn=%#lx phys=%#lx (page_off=%#lx) va_in_page=%#lx\n",
            pid, va, page_to_pfn(page), pa, (unsigned long)(va & (PAGE_SIZE - 1)),
            (unsigned long)(va & (PAGE_SIZE - 1)));
    put_page(page);
    mmput(mm);
    put_task_struct(t);
    return 0;
}
static void __exit vapa_exit(void) { }
module_init(vapa_init);
module_exit(vapa_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("U-AW VA->PA translator");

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
