// SPDX-License-Identifier: GPL-2.0-only
/*
 * ZTE ZX279133 watchdog driver (for ImmortalWrt SG350H).
 *
 * This mirrors the vendor/ZWRT watchdog programming sequence:
 *   - enable the WDT0 pclk/wclk gates in lsp1crpm and select the 32 kHz
 *     clock divider (the ImmortalWrt clk driver does not describe WDT clocks)
 *   - unlock, program CONFIG/LOAD, feed once, wait for STATUS.READY, lock
 *   - keep feeding FEED every 1.5 s from a delayed work item
 *
 * Even if programming/waiting for READY fails, the periodic feed is still
 * installed, so a watchdog that was left running by the boot chain is still
 * serviced.
 */

#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/platform_device.h>
#include <linux/workqueue.h>

#define ZX_WDT_CONFIG		0x04
#define ZX_WDT_LOAD		0x08
#define ZX_WDT_STATUS		0x10
#define ZX_WDT_FEED		0x18
#define ZX_WDT_LOCK		0x1c

#define ZX_WDT_KEY		0x12340000U
#define ZX_WDT_CONFIG_VALUE	(ZX_WDT_KEY | 0x1f00U)
#define ZX_WDT_FEED_MASK	0x3cU
#define ZX_WDT_READY		0x2U
#define ZX_WDT_LOCKED		0x1U

#define ZX_WDT_INPUT_RATE	32768U
#define ZX_WDT_DIVIDER		32U
#define ZX_WDT_COUNT_RATE	(ZX_WDT_INPUT_RATE / ZX_WDT_DIVIDER)
#define ZX_WDT_MAX_COUNT	0xffffU
#define ZX_WDT_DEFAULT_TIMEOUT	60U
#define ZX_WDT_PING_MS		1500U

/* lsp1crpm WDT0 clock control register */
#define ZX_LSP1_CRM_PHYS	0x14f00000U
#define ZX_LSP1_CRM_SIZE	0x1000U
#define ZX_LSP1_WDT0_CLK_CTRL	0x34U
#define ZX_LSP1_WDT_PCLK_GATE	0x1U
#define ZX_LSP1_WDT_WCLK_GATE	0x2U
#define ZX_LSP1_WDT_DIV_SHIFT	11U
#define ZX_LSP1_WDT_DIV_MASK	(0x3ffU << ZX_LSP1_WDT_DIV_SHIFT)

struct zx279133_wdt {
	void __iomem *base;
	struct delayed_work ping_work;
	u32 feed_count;
};

static inline void zx279133_wdt_feed_raw(void __iomem *base)
{
	u32 value = readl(base + ZX_WDT_FEED);

	writel(ZX_WDT_KEY | (value ^ ZX_WDT_FEED_MASK),
	       base + ZX_WDT_FEED);
}

static void zx279133_wdt_ping_work(struct work_struct *work)
{
	struct zx279133_wdt *wdt = container_of(work, struct zx279133_wdt,
						ping_work.work);

	zx279133_wdt_feed_raw(wdt->base);
	schedule_delayed_work(&wdt->ping_work,
			      msecs_to_jiffies(ZX_WDT_PING_MS));
}

static int zx279133_wdt_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct zx279133_wdt *wdt;
	void __iomem *crm;
	u32 timeout = ZX_WDT_DEFAULT_TIMEOUT;
	u32 count, status = 0, v;
	int ret;

	wdt = devm_kzalloc(dev, sizeof(*wdt), GFP_KERNEL);
	if (!wdt)
		return -ENOMEM;

	wdt->base = devm_platform_ioremap_resource(pdev, 0);
	if (IS_ERR(wdt->base))
		return PTR_ERR(wdt->base);

	device_property_read_u32(dev, "timeout-sec", &timeout);
	if (!timeout || timeout > ZX_WDT_MAX_COUNT / ZX_WDT_COUNT_RATE)
		timeout = ZX_WDT_DEFAULT_TIMEOUT;

	/* Enable WDT0 pclk + wclk gates and select divide-by-1 (32768 Hz). */
	crm = devm_ioremap(dev, ZX_LSP1_CRM_PHYS, ZX_LSP1_CRM_SIZE);
	if (crm) {
		v = readl(crm + ZX_LSP1_WDT0_CLK_CTRL);
		v &= ~ZX_LSP1_WDT_DIV_MASK;
		v |= ZX_LSP1_WDT_PCLK_GATE | ZX_LSP1_WDT_WCLK_GATE;
		writel(v, crm + ZX_LSP1_WDT0_CLK_CTRL);
		(void)readl(crm + ZX_LSP1_WDT0_CLK_CTRL);
		udelay(10);
	}

	/* Program like the vendor driver. Errors here are not fatal: the
	 * periodic feed below is always installed. */
	count = ZX_WDT_COUNT_RATE * timeout - 1;
	writel(ZX_WDT_KEY, wdt->base + ZX_WDT_LOCK);
	writel(ZX_WDT_CONFIG_VALUE, wdt->base + ZX_WDT_CONFIG);
	writel(ZX_WDT_KEY | count, wdt->base + ZX_WDT_LOAD);
	zx279133_wdt_feed_raw(wdt->base);

	ret = readl_poll_timeout_atomic(wdt->base + ZX_WDT_STATUS, status,
					status & ZX_WDT_READY, 10, 10000);
	if (!ret) {
		writel(ZX_WDT_KEY | ZX_WDT_LOCKED, wdt->base + ZX_WDT_LOCK);
		dev_info(dev,
			 "watchdog started: timeout=%us count=%u status=%#x\n",
			 timeout, count, status);
	} else {
		dev_warn(dev,
			 "watchdog READY timeout (status=%#x); keeping keepalive feed only\n",
			 status);
	}

	INIT_DELAYED_WORK(&wdt->ping_work, zx279133_wdt_ping_work);
	schedule_delayed_work(&wdt->ping_work,
			      msecs_to_jiffies(ZX_WDT_PING_MS));
	dev_info(dev, "ZX279133 watchdog keepalive active (every %u ms)\n",
		 ZX_WDT_PING_MS);
	return 0;
}

static const struct of_device_id zx279133_wdt_of_match[] = {
	{ .compatible = "zte,zx279133-watchdog" },
	{ }
};
MODULE_DEVICE_TABLE(of, zx279133_wdt_of_match);

static struct platform_driver zx279133_wdt_driver = {
	.probe = zx279133_wdt_probe,
	.driver = {
		.name = "zx279133-watchdog",
		.of_match_table = zx279133_wdt_of_match,
	},
};
module_platform_driver(zx279133_wdt_driver);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("ZTE ZX279133 watchdog keepalive");
