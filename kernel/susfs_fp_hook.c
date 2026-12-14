/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * susfs_fp_hook.c - intercept syscalls by replacing a sys_call_table entry.
 *
 * Why this and not an inline hook
 * -------------------------------
 * sys_call_table[nr] holds a pointer to the kernel's CFI jump-table stub
 * (__arm64_sys_xxx.cfi_jt), and KernelSU reads that very array when it wants the
 * original behaviour (ksu_syscall_table[orig_nr](regs), see ksu_hook_faccessat).
 * Rewriting the instructions of such a wrapper therefore interferes with every
 * other caller of it - measured on this device as an unrecoverable
 *
 *     Internal error: Oops - FPAC: 0000000072000000
 *     pc : __arm64_sys_faccessat+0x2c4/0x848
 *     lr : ksu_hook_faccessat+0x44/0x58 [kernelsu]
 *
 * Replacing the table entry touches data only, so the whole chain stays as the
 * kernel built it:
 *
 *     invoke_syscall()          -> sys_call_table[nr]        (ours)
 *     sys_enter + dispatcher    -> ksu_syscall_table[nr]     (the same array)
 *     ksu_hook_faccessat()      -> our wrapper
 *     our wrapper (not hidden)  -> saved entry -> .cfi_jt stub -> real wrapper
 *
 * Nothing on that path has a rewritten instruction, so BTI, PAC, the CFI jump
 * table and LTO all remain untouched.
 *
 * The write itself reuses the fixmap primitive that the inline hook layer
 * already brought over from KernelSU/SukiSU (phys_from_virt + FIX_TEXT_POKE0 +
 * copy_to_kernel_nofault + stop_machine + d-cache flush): the table is data in
 * .rodata, so only the d-cache needs maintenance - never the i-cache.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/errno.h>
#include <linux/delay.h>
#include <linux/rcupdate.h>
#include <asm/unistd.h>

#include "patch_memory.h"
#include "symbol_resolver.h"
#include "susfs_log.h"
#include "susfs_fp_hook.h"

/* The BTI landing pad of an indirect call target: 'bti c' (an unallocated HINT
 * on cores without BTI, so checking for it is correct either way). */
#define SUSFS_ARM64_BTI_C	0xd503245fu
#define SUSFS_ARM64_BTI_JC	0xd50324dfu
#define SUSFS_ARM64_PACIASP	0xd503233fu
#define SUSFS_ARM64_PACIBSP	0xd503237fu

static susfs_syscall_fn_t *sys_call_table_ptr;
static susfs_syscall_fn_t *compat_sys_call_table_ptr;

/* Upper bound for an index into compat_sys_call_table.  It is NOT __NR_syscalls: the 32-bit
 * table is sized __NR_compat_syscalls (arch/arm64/include/asm/unistd.h:41), which exists only
 * with CONFIG_COMPAT - i.e. exactly when the table does.  The native constant is used as the
 * fallback for the check's own sake, never to index with. */
#ifdef __NR_compat_syscalls
#define SUSFS_FP_COMPAT_MAX_NR	__NR_compat_syscalls
#else
#define SUSFS_FP_COMPAT_MAX_NR	__NR_syscalls
#endif

/* The compat index of a hook, -1 when it has no 32-bit entry (nr_compat 0).  A negative value
 * is not a valid index and is refused by the caller, so it never reaches the table. */
static int fp_compat_nr(const struct susfs_fp_hook *h)
{
	return h->nr_compat ? h->nr_compat : -1;
}

/* One table patch, with the same ordering rule for both tables: the wrapper reads
 * its original out of the module slot, so the slot is published first and the
 * write is verified afterwards. */
static int fp_patch_entry(susfs_syscall_fn_t *table, int nr, const char *name,
			  susfs_syscall_fn_t wrapper, susfs_syscall_fn_t old)
{
	int err;

	err = ksu_patch_text(&table[nr], &wrapper, sizeof(wrapper),
			     KSU_PATCH_TEXT_FLUSH_DCACHE);
	if (err) {
		pr_warn("susfs_fp: %s: write failed %d\n", name, err);
		return err;
	}
	if (READ_ONCE(table[nr]) != wrapper) {
		/* A half-written pointer is worse than none: put the old one back. */
		ksu_patch_text(&table[nr], &old, sizeof(old),
			       KSU_PATCH_TEXT_FLUSH_DCACHE);
		pr_warn("susfs_fp: %s: write did not stick, rolled back\n", name);
		return -EIO;
	}
	return 0;
}

int susfs_fp_init(void)
{
	void *direct, *walked;

	if (sys_call_table_ptr)
		return 0;

	/* Both lookups, because they do not cover the same symbols: on 5.15
	 * find_kernel_symbol_exact() is kallsyms_lookup_name(), while
	 * ksu_resolve_symbol_for_functable_hook() also walks kallsyms_on_each_symbol -
	 * which is how KernelSU resolves this exact symbol.  Data symbols such as
	 * sys_call_table are the reason to keep both. */
	direct = (void *)find_kernel_symbol_exact("sys_call_table");
	sys_call_table_ptr = (susfs_syscall_fn_t *)direct;
	if (!sys_call_table_ptr) {
		walked = ksu_resolve_symbol_for_functable_hook("sys_call_table");
		sys_call_table_ptr = (susfs_syscall_fn_t *)walked;
	}

	if (!sys_call_table_ptr) {
		/* Keep the evidence in the log: direct lookup vs the kallsyms walk, on
		 * this symbol and on a known-good one of each kind. */
		pr_warn("susfs_fp: sys_call_table not found: direct=%px walk=%px "
			"(control: jiffies direct=%px, openat walk=%px)\n",
			direct, walked,
			(void *)find_kernel_symbol_exact("jiffies"),
			ksu_resolve_symbol_for_functable_hook("__arm64_sys_openat"));
		return -ENOENT;
	}

	pr_info("susfs_fp: sys_call_table at %px (entry 0 %px)\n",
		sys_call_table_ptr, (void *)READ_ONCE(sys_call_table_ptr[0]));

	/* Optional: only the hooks with a compat index (nr_compat) need it, and a kernel without
	 * the table just means those hooks stay native-only or cannot arm at all. */
	compat_sys_call_table_ptr =
		(susfs_syscall_fn_t *)find_kernel_symbol_exact("compat_sys_call_table");
	if (!compat_sys_call_table_ptr)
		compat_sys_call_table_ptr =
			(susfs_syscall_fn_t *)ksu_resolve_symbol_for_functable_hook("compat_sys_call_table");
	pr_info("susfs_fp: compat_sys_call_table at %px (%s)\n",
		compat_sys_call_table_ptr, compat_sys_call_table_ptr ? "ok" : "absent");
	return 0;
}

unsigned long susfs_fp_syscall_table(void)
{
	return (unsigned long)sys_call_table_ptr;
}

unsigned long susfs_fp_compat_syscall_table(void)
{
	return (unsigned long)compat_sys_call_table_ptr;
}

void susfs_fp_dump_entry(int nr, const char *sym)
{
	char cfi_name[128];
	unsigned long plain, cfi, resolved;

	if (!sys_call_table_ptr || nr < 0 || nr >= __NR_syscalls) {
		pr_warn("susfs_fp: dump: table %d or nr %d unusable\n", !!sys_call_table_ptr, nr);
		return;
	}

	plain = find_kernel_symbol_exact(sym);
	snprintf(cfi_name, sizeof(cfi_name), "%s.cfi_jt", sym);
	cfi = find_kernel_symbol_exact(cfi_name);
	resolved = (unsigned long)ksu_resolve_symbol_for_functable_hook(sym);

	pr_info("susfs_fp: nr %d table=%px plain=%px cfi_jt=%px resolved=%px -> %s\n",
		nr, (void *)READ_ONCE(sys_call_table_ptr[nr]),
		(void *)plain, (void *)cfi, (void *)resolved,
		(READ_ONCE(sys_call_table_ptr[nr]) == (susfs_syscall_fn_t)cfi) ? "cfi_jt match" :
		((READ_ONCE(sys_call_table_ptr[nr]) == (susfs_syscall_fn_t)plain) ? "plain match" : "neither"));
}

static bool fp_has_landing_pad(const void *fn);

void susfs_fp_dump_wrapper(const char *name, const void *fn)
{
	if (!fn) {
		pr_warn("susfs_fp: %s: no wrapper\n", name);
		return;
	}
	pr_info("susfs_fp: %s at %px first insn 0x%08x (%s)\n", name, fn,
		READ_ONCE(*(const u32 *)fn),
		fp_has_landing_pad(fn) ? "CALL LANDING PAD" : "NO LANDING PAD");
}

static bool fp_has_landing_pad(const void *fn)
{
	switch (READ_ONCE(*(const u32 *)fn)) {
	case SUSFS_ARM64_BTI_C:
	case SUSFS_ARM64_BTI_JC:
	case SUSFS_ARM64_PACIASP:
	case SUSFS_ARM64_PACIBSP:
		return true;
	default:
		return false;
	}
}

/*
 * Whether our wrapper must start with a landing pad, decided by what the table holds now.
 *
 * invoke_syscall() reaches the entry with an indirect call, and that call faults only when the
 * kernel enforces BTI for its own text (CONFIG_ARM64_BTI_KERNEL on a core with BTI).  In that case
 * every entry the kernel put in the table starts with a landing pad.  When the current entry does
 * not, the same call site already lands on a target without one, so a wrapper without one is
 * equally safe.  Measured on a Pixel 6a (GS101, android14-6.1): ARM64_BTI_KERNEL is not set, the
 * cores report no bti, and the wrappers start with the shadow call stack push
 * (0xf800865e, str x30, [x18], #8).  Before this check every table entry (kstat, the getdents64
 * listing filter, opath, create) was refused there.
 *
 * Every entry the hook would replace is checked; if any of them has a landing pad, ours needs one.
 */
static bool fp_pad_required(const struct susfs_fp_hook *h, int cnr)
{
	susfs_syscall_fn_t cur;

	if (h->nr >= 0 && sys_call_table_ptr) {
		cur = READ_ONCE(sys_call_table_ptr[h->nr]);
		if (!cur || fp_has_landing_pad((const void *)cur))
			return true;
	}
	if (cnr >= 0 && compat_sys_call_table_ptr) {
		cur = READ_ONCE(compat_sys_call_table_ptr[cnr]);
		if (!cur || fp_has_landing_pad((const void *)cur))
			return true;
	}
	return false;
}

/* ------------------------------------------------------------------------- *
 * Unload safety
 *
 * An entry that still points at our wrapper when the module text is freed is a
 * time bomb: the next call through invoke_syscall() jumps into an unmapped module
 * address and the kernel dies with an IABT fault (SM8850 / 6.12: ec 0x21, level 3
 * translation fault, "last unloaded: susfs_guard_lkm"), usually hours after the
 * unload because only the syscalls that are actually used fire it.
 *
 * Three rules, all of them no-ops unless something already went wrong:
 *
 *   1. On the way out every restore is read back and retried.  If the saved value
 *      will not stick, the entry is pointed at the kernel's own symbol for that
 *      syscall instead of being left on our wrapper, so it always ends up on
 *      mapped code.
 *   2. On the way in, an entry that does not point at mapped kernel text is a
 *      leftover from an earlier unload.  It is REPAIRED to the resolved kernel
 *      symbol, never adopted as "the original" - saving it is how the dangling
 *      pointer gets outlived the module that owned it.
 *   3. Whatever is still unrepaired is counted and logged as REBOOT REQUIRED.
 *      module_exit() cannot refuse an unload (struct module's exit is void), so
 *      the log is the last line of defence; the loader-side rule that matters far
 *      more is ReSuSFS never calling rmmod in the first place.
 * ------------------------------------------------------------------------- */

static unsigned int fp_restore_failures;

unsigned int susfs_fp_restore_failures(void)
{
	return READ_ONCE(fp_restore_failures);
}

bool susfs_fp_restore_clean(void)
{
	return READ_ONCE(fp_restore_failures) == 0;
}

/* Resolved on first use: __module_address() answers "inside a live module",
 * kernel_text_address() answers "inside the core image".  Neither is exported on
 * every GKI, so both go through kallsyms like the rest of this module. */
static unsigned long (*fp_module_address_fn)(unsigned long);
static int (*fp_kernel_text_address_fn)(unsigned long);
static bool fp_text_check_resolved;

static void fp_resolve_text_check(void)
{
	if (fp_text_check_resolved)
		return;
	fp_module_address_fn = (unsigned long (*)(unsigned long))
		find_kernel_symbol_exact("__module_address");
	fp_kernel_text_address_fn = (int (*)(unsigned long))
		find_kernel_symbol_exact("kernel_text_address");
	fp_text_check_resolved = true;
	if (!fp_module_address_fn && !fp_kernel_text_address_fn)
		pr_warn("susfs_fp: neither __module_address nor kernel_text_address resolved, stale-entry check disabled\n");
}

/* Does this pointer still point at code that is mapped right now?  "Cannot tell"
 * counts as yes: a kernel where the lookups fail behaves exactly as before.
 *
 * __nocfi noinline is not decoration: both probes below are indirect calls through an
 * address resolved from kallsyms, and the compiler instruments such a call site with a
 * KCFI type check.  A mismatch there is a trap, not an error return, so - like
 * susfs_ksu_umount_ask() and the rest of this tree - the call has to sit in a function
 * that carries no CFI check.  noinline keeps LTO from folding it into a caller that
 * does (tools/cfi_sites.py asserts exactly this on the artifact). */
static bool __nocfi noinline fp_addr_is_live(susfs_syscall_fn_t fn)
{
	unsigned long addr = (unsigned long)fn;

	if (!addr)
		return false;
	fp_resolve_text_check();
	if (fp_module_address_fn && fp_module_address_fn(addr))
		return true;
	if (fp_kernel_text_address_fn)
		return fp_kernel_text_address_fn(addr) != 0;
	return true;
}

/* The kernel's own entry for one syscall: the CFI jump-table stub first (what
 * sys_call_table normally holds), the plain symbol second.  0 only when the pointer
 * resolved AND is mapped, so a stale kallsyms answer cannot be written back. */
static int fp_resolve_kernel_entry(const char *sym, susfs_syscall_fn_t *out)
{
	char cfi_name[160];
	unsigned long cand;

	if (!sym || !sym[0])
		return -EINVAL;

	snprintf(cfi_name, sizeof(cfi_name), "%s.cfi_jt", sym);
	cand = find_kernel_symbol_exact(cfi_name);
	if (!cand)
		cand = find_kernel_symbol_exact_any(cfi_name);
	if (cand && fp_addr_is_live((susfs_syscall_fn_t)cand)) {
		*out = (susfs_syscall_fn_t)cand;
		return 0;
	}

	cand = find_kernel_symbol_exact(sym);
	if (!cand)
		cand = find_kernel_symbol_exact_any(sym);
	if (!cand)
		cand = (unsigned long)ksu_resolve_symbol_for_functable_hook(sym);
	if (cand && fp_addr_is_live((susfs_syscall_fn_t)cand)) {
		*out = (susfs_syscall_fn_t)cand;
		return 0;
	}
	return -ENOENT;
}

/* Writes one table entry and proves it took.  The wanted value is tried twice (the
 * second attempt covers a write that lost a race against another patch of the same
 * word - KernelSU keeps its own copy of this table); if it still will not stick the
 * kernel symbol for that syscall is used instead.  Returns 0 only when the entry is
 * verified to hold one of them. */
static int fp_restore_entry(susfs_syscall_fn_t *table, int nr, const char *sym,
			    const char *name, susfs_syscall_fn_t orig)
{
	susfs_syscall_fn_t cand[2];
	int n = 0, i, attempt, err = 0;

	if (orig)
		cand[n++] = orig;
	if (!fp_resolve_kernel_entry(sym, &cand[n]) && (n == 0 || cand[n] != cand[0]))
		n++;

	for (i = 0; i < n; i++) {
		for (attempt = 1; attempt <= 2; attempt++) {
			err = ksu_patch_text(&table[nr], &cand[i], sizeof(cand[i]),
					     KSU_PATCH_TEXT_FLUSH_DCACHE);
			if (!err && READ_ONCE(table[nr]) == cand[i]) {
				if (i > 0)
					pr_warn("susfs_fp: %s: nr %d saved value %px would not stick, entry restored to the kernel symbol %px instead\n",
						name, nr, (void *)orig, (void *)cand[i]);
				else if (attempt > 1)
					pr_warn("susfs_fp: %s: nr %d restore needed %d attempts\n",
						name, nr, attempt);
				return 0;
			}
		}
		pr_warn("susfs_fp: %s: nr %d write of %px failed (err %d, entry now %px)\n",
			name, nr, (void *)cand[i], err, (void *)READ_ONCE(table[nr]));
	}

	WRITE_ONCE(fp_restore_failures, READ_ONCE(fp_restore_failures) + 1);
	pr_err("susfs_fp: %s: nr %d could not be disarmed, entry %px still points at this module - REBOOT REQUIRED before it is unloaded\n",
	       name, nr, (void *)READ_ONCE(table[nr]));
	return -EIO;
}

int susfs_fp_install(struct susfs_fp_hook *h)
{
	susfs_syscall_fn_t old;
	int cnr, err;
	bool native_done = false, compat_done = false;

	if (h->installed)
		return 0;
	if (!sys_call_table_ptr) {
		err = susfs_fp_init();
		if (err)
			return err;
	}
	/* nr < 0 is "no native entry", not a typo (see struct susfs_fp_hook): the AArch32-only
	 * syscalls live in the compat table alone, and arm64's sys_call_table[5] is setxattr. */
	if (h->nr >= __NR_syscalls) {
		pr_warn("susfs_fp: %s: bogus nr %d\n", h->name, h->nr);
		return -EINVAL;
	}
	/* The compat number has its own bound, and a negative one is refused here rather than
	 * treated as "none": only nr_compat == 0 means "this hook has no 32-bit entry". */
	if (h->nr_compat < 0 || h->nr_compat >= SUSFS_FP_COMPAT_MAX_NR) {
		pr_warn("susfs_fp: %s: bogus compat nr %d\n", h->name, h->nr_compat);
		return -EINVAL;
	}
	cnr = fp_compat_nr(h);
	if (h->nr < 0 && cnr < 0) {
		pr_warn("susfs_fp: %s: no native entry and no compat entry\n", h->name);
		return -EINVAL;
	}
	if (!h->wrapper) {
		pr_warn("susfs_fp: %s has no wrapper - not installed\n", h->name);
		return -EINVAL;
	}
	if (fp_pad_required(h, cnr) && !fp_has_landing_pad((const void *)h->wrapper)) {
		pr_warn("susfs_fp: %s has no valid call landing pad (0x%08x) - not installed\n",
			h->name, READ_ONCE(*(const u32 *)h->wrapper));
		return -EINVAL;
	}
	if (h->wrapper_compat && fp_pad_required(h, cnr) &&
	    !fp_has_landing_pad((const void *)h->wrapper_compat)) {
		pr_warn("susfs_fp: %s compat wrapper has no valid call landing pad (0x%08x) - not installed\n",
			h->name, READ_ONCE(*(const u32 *)h->wrapper_compat));
		return -EINVAL;
	}

	if (h->nr >= 0) {
		old = READ_ONCE(sys_call_table_ptr[h->nr]);
		if (!old) {
			pr_warn("susfs_fp: %s: table entry is NULL\n", h->name);
			return -ENOENT;
		}
		if (old == h->wrapper) {
			pr_warn("susfs_fp: %s: native entry already points at our wrapper - stale from a previous load, refusing to recurse\n",
				h->name);
			return -EINVAL;
		}
		/* A pointer into freed module text looks exactly like "the original" to the code
		 * below, and adopting it is how the 12-04/12-09 panics happen: the reloaded module
		 * saves it, writes it back on exit, and the entry keeps pointing at a module that
		 * no longer exists.  Repair it to the kernel's own symbol first; only when even
		 * that cannot be resolved does the hook stay unarmed - and then the log says the
		 * table needs a reboot, because nothing else can put a valid pointer back. */
		if (!fp_addr_is_live(old)) {
			susfs_syscall_fn_t fixed = NULL;

			/* "Not live" can also mean the text check simply cannot see a section this
			 * kernel maps, so let kallsyms have the last word: when it resolves the very
			 * pointer the table already holds, the entry is fine and is left alone. */
			if (!fp_resolve_kernel_entry(h->sym, &fixed) && fixed == old) {
				pr_info("susfs_fp: %s: entry %px is not in a text range this kernel reports, but kallsyms resolves it as %s - keeping it\n",
					h->name, (void *)old, h->sym);
			} else if (fixed &&
				   !fp_restore_entry(sys_call_table_ptr, h->nr, h->sym, h->name, fixed)) {
				pr_warn("susfs_fp: %s: native entry %px pointed at code that is not mapped (left over from an earlier unload) - repaired to %px\n",
					h->name, (void *)old, (void *)fixed);
				old = READ_ONCE(sys_call_table_ptr[h->nr]);
				if (!old) {
					pr_warn("susfs_fp: %s: table entry is NULL after the repair\n", h->name);
					return -ENOENT;
				}
			} else {
				pr_err("susfs_fp: %s: native entry %px points at code that is not mapped and cannot be repaired - REBOOT REQUIRED, not arming\n",
				       h->name, (void *)old);
				return -EIO;
			}
		}

		/* Publish the original BEFORE the table points at us: the wrapper reads this
		 * slot, so a table entry that is live while the slot is still NULL would jump
		 * to zero on another CPU.  The slot is never cleared again for the same
		 * reason - once the entry is restored, nothing calls the wrapper any more. */
		h->orig = old;
		if (h->orig_slot)
			WRITE_ONCE(*h->orig_slot, old);
		smp_wmb();

		err = fp_patch_entry(sys_call_table_ptr, h->nr, h->name, h->wrapper, old);
		if (err)
			return err;
		native_done = true;
	}

	/* The 32-bit table is a second, independent entry: a compat task never reads
	 * sys_call_table, so an entry that is only patched natively is simply not
	 * there for it - and the compat index is its own number system, never h->nr. */
	if (cnr >= 0) {
		if (!compat_sys_call_table_ptr) {
			pr_warn("susfs_fp: %s: compat_sys_call_table absent, no 32-bit entry\n",
				h->name);
		} else {
			susfs_syscall_fn_t cold = READ_ONCE(compat_sys_call_table_ptr[cnr]);
			susfs_syscall_fn_t compat_wrapper = h->wrapper_compat ? h->wrapper_compat : h->wrapper;

			if (!cold) {
				pr_warn("susfs_fp: %s: compat entry %d is NULL\n",
					h->name, cnr);
			} else if (cold == compat_wrapper) {
				pr_warn("susfs_fp: %s: compat entry %d already points at our wrapper - stale from a previous load, refusing to recurse\n",
					h->name, cnr);
				if (native_done)
					ksu_patch_text(&sys_call_table_ptr[h->nr], &h->orig,
						       sizeof(h->orig), KSU_PATCH_TEXT_FLUSH_DCACHE);
				return -EINVAL;
			} else if (!fp_addr_is_live(cold)) {
				/* A compat hook carries one symbol name and it is the native one, so
				 * there is nothing to repair this entry with.  Leave it untouched, arm the
				 * native side as usual, and say plainly what the consequence is. */
				pr_err("susfs_fp: %s: compat entry %d (%px) points at code that is not mapped (left over from an earlier unload) - no compat symbol to repair it with, leaving it alone; 32-bit callers of this syscall are unsafe until reboot\n",
				       h->name, cnr, (void *)cold);
			} else {
				h->orig_compat = cold;
				if (h->orig_slot_compat)
					WRITE_ONCE(*h->orig_slot_compat, cold);
				smp_wmb();
				err = fp_patch_entry(compat_sys_call_table_ptr, cnr, h->name,
						     compat_wrapper, cold);
				if (err) {
					/* Keep the two tables consistent rather than half-armed. */
					if (native_done)
						ksu_patch_text(&sys_call_table_ptr[h->nr], &h->orig,
							       sizeof(h->orig), KSU_PATCH_TEXT_FLUSH_DCACHE);
					return err;
				}
				compat_done = true;
				pr_info("susfs_fp: %s: compat entry %d armed (original %px)\n",
					h->name, cnr, (void *)cold);
			}
		}
	}

	if (!native_done && !compat_done) {
		/* Reported as a failure so a caller that counts its armed entries does not
		 * record this one as live - there is nothing in either table. */
		pr_warn("susfs_fp: %s: no entry could be armed\n", h->name);
		return -ENOENT;
	}

	h->installed = true;

	pr_info("susfs_fp: nr %d compat %d (%s) armed: table=%px -> %px, original %px/%px\n",
		h->nr, cnr, h->name, h->nr >= 0 ? (void *)&sys_call_table_ptr[h->nr] : NULL,
		(void *)h->wrapper, (void *)h->orig, (void *)h->orig_compat);
	return 0;
}

void susfs_fp_remove(struct susfs_fp_hook *h)
{
	susfs_syscall_fn_t compat_wrapper;
	bool native_ours = true, restored = true;
	int cnr, err;

	if (!h->installed || !sys_call_table_ptr)
		return;

	cnr = fp_compat_nr(h);
	compat_wrapper = h->wrapper_compat ? h->wrapper_compat : h->wrapper;

	if (h->nr >= 0 && READ_ONCE(sys_call_table_ptr[h->nr]) != h->wrapper) {
		pr_warn("susfs_fp: nr %d is not ours any more, leaving the native entry alone\n",
			h->nr);
		native_ours = false;
	}

	if (cnr >= 0 && compat_sys_call_table_ptr && h->orig_compat &&
	    READ_ONCE(compat_sys_call_table_ptr[cnr]) == compat_wrapper) {
		err = fp_restore_entry(compat_sys_call_table_ptr, cnr, h->sym,
				       h->name, h->orig_compat);
		if (err) {
			pr_warn("susfs_fp: %s: compat entry %d restore failed %d\n",
				h->name, cnr, err);
			restored = false;
		} else {
			pr_info("susfs_fp: %s: compat entry %d restored\n", h->name, cnr);
		}
	}

	/* nr < 0 means there is no native entry: only the compat one above was ours. */
	if (h->nr >= 0 && native_ours) {
		err = fp_restore_entry(sys_call_table_ptr, h->nr, h->sym, h->name, h->orig);
		if (err) {
			pr_warn("susfs_fp: nr %d restore failed %d\n", h->nr, err);
			restored = false;
		} else {
			pr_info("susfs_fp: nr %d (%s) disarmed, entry %px restored\n",
				h->nr, h->name, (void *)h->orig);
		}
	}

	/* Keep `installed` set while an entry is still ours, so a second unload attempt
	 * retries the restore instead of reporting a clean one.  Clearing it regardless
	 * was the silent half of the bug: the module then said "disarmed, restored" while
	 * a table slot still pointed into text the kernel was about to free. */
	if (restored)
		h->installed = false;
}

/* Wait until nothing can be inside a wrapper before the module text goes away.
 *
 * Restoring the table entry only stops NEW calls: a task that already picked the
 * wrapper out of the table is running module code right now, and rmmod would free
 * it under its feet.  synchronize_rcu() alone does not cover it - the syscall
 * path is not an RCU read-side section for this purpose - so the same
 * synchronize_rcu_tasks() drain the LSM layer uses is repeated here (resolved at
 * runtime and called through a __nocfi wrapper; a delay is the fallback). */
static void (*fp_sync_rcu_tasks_fn)(void);
static bool fp_sync_looked_up;

static __nocfi void fp_call_drain(void (*fn)(void))
{
	fn();
}

void susfs_fp_drain(void)
{
	if (!fp_sync_looked_up) {
		fp_sync_rcu_tasks_fn = (void *)find_kernel_symbol_exact("synchronize_rcu_tasks");
		fp_sync_looked_up = true;
		if (!fp_sync_rcu_tasks_fn)
			pr_warn("susfs_fp: synchronize_rcu_tasks not found, using a delay\n");
	}

	synchronize_rcu();
	if (fp_sync_rcu_tasks_fn)
		fp_call_drain(fp_sync_rcu_tasks_fn);
	else
		msleep(50);
}
