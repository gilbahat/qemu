/*
 * QTest testcase for the Google Compute Engine SCSI controller and disk
 *
 * Copyright (c) 2026 Contributors as noted in the AUTHORS file
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * The expected bytes were recorded from the real device; where they are the
 * disk's name or size, they are those of the disk made here. See
 * docs/system/devices/scsi/gce-scsi.rst.
 *
 * The driver below is its own rather than libqos's, so that it can put
 * thousands of requests in the ring at once: that is what no other virtio
 * device in the tree has room for.
 */

#include "qemu/osdep.h"
#include "libqtest.h"
#include "libqos/pci-pc.h"
#include "libqos/pci.h"
#include "qemu/bswap.h"
#include "qemu/cutils.h"
#include "qobject/qdict.h"
#include "hw/pci/pci_regs.h"
#include "standard-headers/linux/virtio_ring.h"
#include "standard-headers/linux/virtio_scsi.h"

#define DEVFN       QPCI_DEVFN(4, 0)
#define DISK_BLOCKS (16 * 2048)     /* 16 MiB */

#define QSIZE       16384
#define RING        0x01000000      /* the request queue, and what it uses */
#define RING_AVAIL  (RING + QSIZE * 16)
#define RING_USED   (RING + 0x49000)
#define EVENTQ      0x01100000
#define CMD         0x01200000
#define DATA        0x01210000
#define RESP        0x01400000
#define RESP_SIZE   128

#define REG_FEATURES    0
#define REG_GUEST_FEAT  4
#define REG_PFN         8
#define REG_QUEUE_SIZE  12
#define REG_QUEUE_SEL   14
#define REG_NOTIFY      16
#define REG_STATUS      18
#define REG_CONFIG      20      /* 24 with MSI-X enabled, which it is not */

typedef struct {
    QTestState *qts;
    QPCIBus *bus;
    QPCIDevice *dev;
    QPCIBar bar;
    uint16_t avail;             /* requests made available so far */
    char *disk;
} Gce;

typedef struct {
    uint8_t response, status;
    uint32_t resid;
    uint8_t key, asc, ascq;
    uint8_t data[512];
} Answer;

static QTestState *gce_qemu(const char *disk, const char *extra)
{
    return qtest_initf("-M pc -nodefaults -device gce-scsi,id=s,addr=04.0 "
                       "-drive file=%s,if=none,id=d,format=raw%s", disk, extra);
}

static void gce_attach(Gce *g)
{
    g->bus = qpci_new_pc(g->qts, NULL);
    g->dev = qpci_device_find(g->bus, DEVFN);
    g_assert_nonnull(g->dev);
}

static Gce *gce_start(const char *extra)
{
    Gce *g = g_new0(Gce, 1);
    int fd = g_file_open_tmp("gce-scsi.XXXXXX", &g->disk, NULL);

    g_assert_cmpint(fd, >=, 0);
    g_assert_cmpint(ftruncate(fd, DISK_BLOCKS * 512), ==, 0);
    close(fd);
    g->qts = gce_qemu(g->disk, extra);
    gce_attach(g);
    return g;
}

static void gce_stop(Gce *g)
{
    g_free(g->dev);
    qpci_free_pc(g->bus);
    qtest_quit(g->qts);
    unlink(g->disk);
    g_free(g->disk);
    g_free(g);
}

static void gce_queue(Gce *g, int n, uint32_t addr)
{
    qpci_io_writew(g->dev, g->bar, REG_QUEUE_SEL, n);
    qpci_io_writel(g->dev, g->bar, REG_PFN, addr >> 12);
}

static void gce_driver(Gce *g, uint32_t features)
{
    qpci_device_enable(g->dev);
    g->bar = qpci_iomap(g->dev, 0, NULL);
    qpci_io_writeb(g->dev, g->bar, REG_STATUS, 0);
    qpci_io_writeb(g->dev, g->bar, REG_STATUS, 3);
    qpci_io_writel(g->dev, g->bar, REG_GUEST_FEAT, features);
    gce_queue(g, 1, EVENTQ);
    gce_queue(g, 2, RING);
    qpci_io_writeb(g->dev, g->bar, REG_STATUS, 7);
}

static Gce *gce_start_driver(const char *extra)
{
    Gce *g = gce_start(extra);

    gce_driver(g, 0);
    return g;
}

static void gce_wait_used(Gce *g)
{
    gint64 end = g_get_monotonic_time() + 30 * G_TIME_SPAN_SECOND;

    while (qtest_readw(g->qts, RING_USED + 2) != g->avail) {
        g_assert_cmpint(g_get_monotonic_time(), <, end);
        qtest_clock_step(g->qts, 1000);
    }
}

static void put_desc(struct vring_desc *d, uint64_t addr, uint32_t len,
                     uint16_t flags, uint16_t next)
{
    d->addr = cpu_to_le64(addr);
    d->len = cpu_to_le32(len);
    d->flags = cpu_to_le16(flags);
    d->next = cpu_to_le16(next);
}

/* One command: @out bytes of @a->data to the disk, or @in bytes from it. */
static void gce_cmd(Gce *g, int target, int lun, const uint8_t *cdb, int len,
                    uint32_t out, uint32_t in, Answer *a)
{
    struct virtio_scsi_cmd_req req = { .lun = { 1, target, 0x40, lun } };
    struct virtio_scsi_cmd_resp resp = { .response = 0xff };
    struct vring_desc d[3];
    /* Somewhere else each time, all over the table. */
    uint16_t head = g->avail * 4099 % (QSIZE - 3);
    int n = 0;

    memcpy(req.cdb, cdb, len);
    qtest_memwrite(g->qts, CMD, &req, sizeof(req));
    qtest_memwrite(g->qts, RESP, &resp, sizeof(resp));
    put_desc(&d[n++], CMD, sizeof(req), VRING_DESC_F_NEXT, head + 1);
    if (out) {
        qtest_memwrite(g->qts, DATA, a->data, MIN(out, sizeof(a->data)));
        put_desc(&d[n++], DATA, out, VRING_DESC_F_NEXT, head + 2);
    }
    put_desc(&d[n], RESP, sizeof(resp),
             VRING_DESC_F_WRITE | (in ? VRING_DESC_F_NEXT : 0), head + n + 1);
    n++;
    if (in) {
        put_desc(&d[n++], DATA, in, VRING_DESC_F_WRITE, 0);
    }
    qtest_memwrite(g->qts, RING + head * 16, d, n * 16);
    qtest_writew(g->qts, RING_AVAIL + 4 + g->avail % QSIZE * 2, head);
    qtest_writew(g->qts, RING_AVAIL + 2, ++g->avail);
    qpci_io_writew(g->dev, g->bar, REG_NOTIFY, 2);
    gce_wait_used(g);

    qtest_memread(g->qts, RESP, &resp, sizeof(resp));
    memset(a, 0, sizeof(*a));
    a->response = resp.response;
    a->status = resp.status;
    a->resid = le32_to_cpu(resp.resid);
    if (resp.sense_len) {
        g_assert_cmphex(resp.sense[0], ==, 0x70);
        a->key = resp.sense[2];
        a->asc = resp.sense[12];
        a->ascq = resp.sense[13];
    }
    if (in) {
        qtest_memread(g->qts, DATA, a->data, MIN(in, sizeof(a->data)));
    }
}

static int parse_hex(const char *hex, uint8_t *out)
{
    g_auto(GStrv) words = g_strsplit_set(hex, " ", -1);
    int n = 0;

    for (char **w = words; *w; w++) {
        if (**w) {
            unsigned long byte;

            g_assert_cmpint(qemu_strtoul(*w, NULL, 16, &byte), ==, 0);
            out[n++] = byte;
        }
    }
    return n;
}

/* The command answers with exactly these bytes, and @zeros more. */
static void check_answer(Gce *g, const char *cdb_hex, int in,
                         const char *expect_hex, int zeros)
{
    uint8_t cdb[32], expect[512] = { 0 };
    int len = parse_hex(cdb_hex, cdb);
    int n = parse_hex(expect_hex, expect) + zeros;
    Answer a;

    g_test_message("%s", cdb_hex);
    gce_cmd(g, 1, 0, cdb, len, 0, in, &a);
    g_assert_cmpint(a.response, ==, VIRTIO_SCSI_S_OK);
    g_assert_cmpint(a.status, ==, 0);
    g_assert_cmpmem(a.data, in - a.resid, expect, n);
}

static void check_sense(Gce *g, const char *cdb_hex, int out, int in,
                        int key, int asc, int ascq)
{
    uint8_t cdb[32];
    int len = parse_hex(cdb_hex, cdb);
    Answer a = { 0 };

    g_test_message("%s", cdb_hex);
    gce_cmd(g, 1, 0, cdb, len, out, in, &a);
    g_assert_cmpint(a.response, ==, VIRTIO_SCSI_S_OK);
    g_assert_cmpint(a.status, ==, key ? 2 : 0);
    g_assert_cmphex(a.key, ==, key);
    g_assert_cmphex(a.asc, ==, asc);
    g_assert_cmphex(a.ascq, ==, ascq);
}

#define DISK ",cache=writeback -device gce-pd,bus=s.0,scsi-id=1,drive=d"

static void test_pci(void)
{
    Gce *g = gce_start(DISK);
    uint8_t expect[256] = {
        [0x00] = 0xf4, 0x1a, 0x04, 0x10, 0x00, 0x00, 0x10, 0x00,
        [0x10] = 0x01,
        [0x2c] = 0xf4, 0x1a, 0x08, 0x00,
        [0x34] = 0x80,
        [0x3d] = 0x01,
        [0x80] = 0x11, 0x00, 0x03, 0x00, 0x09, 0x00, 0x00, 0x00,
                 0x01, 0x00, 0x00, 0x00,
    };

    for (int i = 0; i < sizeof(expect); i++) {
        uint8_t byte = qpci_config_readb(g->dev, i);

        if (byte != expect[i]) {
            g_test_message("config space %02x", i);
        }
        g_assert_cmphex(byte, ==, expect[i]);
    }
    qpci_config_writel(g->dev, PCI_BASE_ADDRESS_0, ~0);
    g_assert_cmphex(qpci_config_readl(g->dev, PCI_BASE_ADDRESS_0), ==,
                    0xffffffc1);
    qpci_config_writel(g->dev, PCI_BASE_ADDRESS_1, ~0);
    g_assert_cmphex(qpci_config_readl(g->dev, PCI_BASE_ADDRESS_1), ==,
                    0xffffff80);
    gce_stop(g);
}

static void test_registers(void)
{
    static const uint32_t config[] = { 1, 64, 512, 256, 32, 96, 32,
                                       253 << 16 | 1, 1, 0 };
    Gce *g = gce_start(DISK);

    qpci_device_enable(g->dev);
    g->bar = qpci_iomap(g->dev, 0, NULL);
    g_assert_cmphex(qpci_io_readl(g->dev, g->bar, REG_FEATURES), ==,
                    0x20000006);
    for (int q = 0; q < 6; q++) {
        qpci_io_writew(g->dev, g->bar, REG_QUEUE_SEL, q);
        g_assert_cmpint(qpci_io_readw(g->dev, g->bar, REG_QUEUE_SIZE), ==,
                        q < 3 ? QSIZE : 0);
    }
    for (int i = 0; i < ARRAY_SIZE(config); i++) {
        g_assert_cmpint(qpci_io_readl(g->dev, g->bar, REG_CONFIG + i * 4), ==,
                        config[i]);
    }
    gce_stop(g);

    /* What stock EDK2 needs */
    g = gce_start(DISK " -global gce-scsi-device.max_channel=0");
    qpci_device_enable(g->dev);
    g->bar = qpci_iomap(g->dev, 0, NULL);
    g_assert_cmphex(qpci_io_readl(g->dev, g->bar, REG_CONFIG + 28), ==,
                    253 << 16);
    gce_stop(g);
}

static void test_identity(void)
{
    Gce *g = gce_start_driver(DISK);

    /* The first command of all: no unit attention is pending. */
    check_sense(g, "00 00 00 00 00 00", 0, 0, 0, 0, 0);

    check_answer(g, "12 00 00 00 ff 00", 255,
                 "00 00 06 02 5c 00 00 02 47 6f 6f 67 6c 65 20 20 "
                 "50 65 72 73 69 73 74 65 6e 74 44 69 73 6b 20 20 "
                 "31 20 20 20 00 00 00 00 00 00 00 00 00 00 00 00 "
                 "00 00 00 00 00 00 00 00 00 00 00 80 04 61 04 c0", 32);
    check_answer(g, "12 00 00 00 05 00", 5, "00 00 06 02 5c", 0);
    check_answer(g, "12 01 00 00 ff 00", 255,
                 "00 00 00 06 00 80 83 b0 b1 b2", 0);
    check_answer(g, "12 01 80 00 ff 00", 255,
                 "00 80 00 14 20 20 20 20 20 20 20 20 20 20 20 20 "
                 "20 20 20 20 20 20 20 20", 0);
    /* persistent-disk-0 */
    check_answer(g, "12 01 83 00 ff 00", 255,
                 "00 83 00 15 02 00 00 11 70 65 72 73 69 73 74 65 "
                 "6e 74 2d 64 69 73 6b 2d 30", 0);
    check_answer(g, "12 01 b0 00 ff 00", 255,
                 "00 b0 00 3c 01 00 00 00 00 00 02 00 00 00 00 00 "
                 "00 00 00 00 00 00 80 00 00 00 00 01 00 00 00 00 "
                 "00 00 00 00 00 00 00 00 00 00 80 00", 20);
    check_answer(g, "12 01 b1 00 ff 00", 255, "00 b1 00 3c 04 01", 58);
    check_answer(g, "12 01 b2 00 ff 00", 255, "00 b2 00 04 00 84 00 00", 0);

    check_answer(g, "1a 00 3f 00 ff 00", 255,
                 "1f 00 10 08 00 00 00 00 00 00 02 00 "
                 "08 12 04 00 00 00 00 00 00 00 00 00 01", 7);
    check_answer(g, "1a 00 3f ff ff 00", 255,
                 "1f 00 10 08 00 00 00 00 00 00 02 00 "
                 "08 12 04 00 00 00 00 00 00 00 00 00 01", 7);
    check_answer(g, "1a 08 08 00 ff 00", 255,
                 "17 00 10 00 08 12 04 00 00 00 00 00 00 00 00 00 01", 7);
    check_answer(g, "1a 00 48 00 ff 00", 255,
                 "1f 00 10 08 00 00 00 00 00 00 02 00 08 12", 18);

    check_answer(g, "25 00 00 00 00 00 00 00 00 00", 8,
                 "00 00 7f ff 00 00 02 00", 0);
    check_answer(g, "9e 10 00 00 00 00 00 00 00 00 00 00 00 ff 00 00", 255,
                 "00 00 00 00 00 00 7f ff 00 00 02 00 00 03 c0", 17);
    check_answer(g, "a0 00 00 00 00 00 00 00 00 ff 00 00", 255,
                 "00 00 00 08", 12);
    check_answer(g, "a0 00 01 00 00 00 00 00 00 ff 00 00", 255, "", 8);
    check_answer(g, "a0 00 00 00 00 00 00 00 00 04 00 00", 4,
                 "00 00 00 08", 0);
    /* An allocation length of 4096, and a buffer of 255 */
    check_answer(g, "a0 00 00 00 00 00 00 00 10 00 00 00", 255,
                 "00 00 00 08", 12);
    check_answer(g, "03 00 00 00 ff 00", 255,
                 "70 00 00 00 00 00 00 0a", 10);
    check_answer(g, "a3 0c 01 93 00 00 00 00 00 ff 00 00", 255,
                 "00 03 00 10 93 f8 ff ff ff ff ff ff ff ff ff ff "
                 "ff ff 1f ff", 0);
    check_answer(g, "a3 0c 01 12 00 00 00 00 00 ff 00 00", 255, "", 4);
    gce_stop(g);
}

static void test_refused(void)
{
    /* None of these exists, whatever scsi-hd has. */
    static const char *const opcodes[] = {
        "a8 00 00 00 00 00 00 00 00 01 00 00",              /* READ(12) */
        "aa 00 00 00 00 00 00 00 00 01 00 00",              /* WRITE(12) */
        "2e 00 00 00 00 00 00 00 01 00",                    /* WRITE VERIFY */
        "41 00 00 00 00 00 00 00 01 00",                    /* WRITE SAME */
        "89 00 00 00 00 00 00 00 00 00 00 00 00 01 00 00",  /* COMPARE */
        "15 10 00 00 18 00", "55 10 00 00 00 00 00 00 18 00",
        "5a 00 08 00 00 00 00 00 ff 00",                    /* MODE SENSE */
        "5e 00 00 00 00 00 00 00 ff 00", "5f 00 00 00 00 00 00 00 18 00",
        "1d 04 00 00 00 00", "56 00 00 00 00 00 00 00 00 00",
        "91 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",  /* SYNC CACHE */
        "1b 00 00 00 01 00", "1e 00 00 00 00 00",
        "4d 00 40 00 00 00 00 00 ff 00", "2b 00 00 00 00 00 00 00 00 00",
        "9e 12 00 00 00 00 00 00 00 00 00 00 00 ff 00 00",
        "a3 0a 00 00 00 00 00 00 00 ff 00 00",
        "af 00 00 00 00 00 00 00 00 01 00 00", "ff 00 00 00 00 00",
    };
    static const struct {
        const char *cdb;
        int out, in;
        int asc;
    } fields[] = {
        { "12 00 80 00 ff 00", 0, 255, 0x24 },
        { "12 01 b3 00 ff 00", 0, 255, 0x24 },
        { "1a 00 04 00 ff 00", 0, 255, 0x24 },
        { "1a 00 c8 00 ff 00", 0, 255, 0x39 },              /* saved */
        { "a0 00 03 00 00 00 00 00 00 ff 00 00", 0, 255, 0x24 },
        { "03 01 00 00 ff 00", 0, 255, 0x24 },
        { "a3 0c 00 00 00 00 00 00 00 ff 00 00", 0, 255, 0x24 },
        { "88 20 00 00 00 00 00 00 00 00 00 00 00 01 00 00", 0, 512, 0x24 },
        /* that, and not an overrun, though the buffer is too short as well */
        { "88 20 00 00 00 00 00 00 00 00 00 00 00 01 00 00", 0, 8, 0x24 },
        { "2f 02 00 00 00 00 00 00 00 00", 0, 0, 0x24 },
        /* a transfer of one block more than it takes */
        { "28 00 00 00 00 00 00 02 01 00", 0, 513 * 512, 0x24 },
        { "28 00 00 00 80 00 00 00 01 00", 0, 512, 0x21 },
        { "93 01 00 00 00 00 00 00 00 00 00 00 00 08 00 00", 0, 0, 0x24 },
        { "42 00 00 00 00 00 00 00 00 00", 0, 0, 0x1a },
        { "42 00 00 00 00 00 00 00 08 00", 8, 0, 0x1a },
    };
    Gce *g = gce_start_driver(DISK);

    for (int i = 0; i < ARRAY_SIZE(opcodes); i++) {
        check_sense(g, opcodes[i], 0, 0, 5, 0x20, 0);
    }
    /* The same refusal when a driver brings the data along. */
    check_sense(g, opcodes[0], 0, 512, 5, 0x20, 0);
    check_sense(g, opcodes[1], 512, 0, 5, 0x20, 0);
    for (int i = 0; i < ARRAY_SIZE(fields); i++) {
        check_sense(g, fields[i].cdb, fields[i].out, fields[i].in,
                    5, fields[i].asc, 0);
    }
    gce_stop(g);
}

static void test_targets(void)
{
    static const struct { int target, lun, response; } t[] = {
        { 0, 0, VIRTIO_SCSI_S_BAD_TARGET }, { 1, 0, VIRTIO_SCSI_S_OK },
        { 1, 1, VIRTIO_SCSI_S_BAD_TARGET }, { 2, 0, VIRTIO_SCSI_S_BAD_TARGET },
        { 253, 0, VIRTIO_SCSI_S_BAD_TARGET },
    };
    Gce *g = gce_start_driver(DISK);
    uint8_t tur[6] = { 0 };
    Answer a;

    for (int i = 0; i < ARRAY_SIZE(t); i++) {
        gce_cmd(g, t[i].target, t[i].lun, tur, 6, 0, 0, &a);
        g_assert_cmpint(a.response, ==, t[i].response);
    }
    gce_stop(g);
}

static void test_data(void)
{
    static const uint8_t write[] = { 0x2a, 8, 0, 0, 0, 7, 0, 0, 1, 0 };
    static const uint8_t read[] = { 0x88, 0, 0, 0, 0, 0, 0, 0, 0, 7,
                                    0, 0, 0, 1, 0, 0 };
    static const uint8_t unmap[] = { 0x42, 0, 0, 0, 0, 0, 0, 0, 24, 0 };
    Gce *g = gce_start_driver(DISK ",share-rw=off");
    uint8_t pattern[512];
    Answer a = { 0 };

    for (int i = 0; i < sizeof(pattern); i++) {
        pattern[i] = i * 7 + 1;
    }
    memcpy(a.data, pattern, 512);
    gce_cmd(g, 1, 0, write, sizeof(write), 512, 0, &a);
    g_assert_cmpint(a.status, ==, 0);
    gce_cmd(g, 1, 0, read, sizeof(read), 0, 512, &a);
    g_assert_cmpint(a.status, ==, 0);
    g_assert_cmpmem(a.data, 512, pattern, 512);

    /* Blocks do not go into a buffer that is too short for them. */
    gce_cmd(g, 1, 0, read, sizeof(read), 0, 256, &a);
    g_assert_cmpint(a.response, ==, VIRTIO_SCSI_S_OVERRUN);

    /* The largest transfer there is, and commands without data. */
    check_sense(g, "28 00 00 00 00 00 00 02 00 00", 0, 512 * 512, 0, 0, 0);
    check_sense(g, "35 00 00 00 00 00 00 00 00 00", 0, 0, 0, 0, 0);
    check_sense(g, "2f 00 00 00 00 00 00 00 08 00", 0, 0, 0, 0, 0);
    check_sense(g, "28 00 00 00 00 00 00 00 00 00", 0, 0, 0, 0, 0);

    memset(&a, 0, sizeof(a));
    stw_be_p(a.data, 22);
    stw_be_p(a.data + 2, 16);
    stq_be_p(a.data + 8, 0);
    stl_be_p(a.data + 16, 8);
    gce_cmd(g, 1, 0, unmap, sizeof(unmap), 24, 0, &a);
    g_assert_cmpint(a.status, ==, 0);
    gce_stop(g);
}

static void test_read_only(void)
{
    Gce *g = gce_start_driver(",readonly=on -device gce-pd,bus=s.0,scsi-id=1,"
                              "drive=d,device_id=some-name,rotation_rate=1");

    check_answer(g, "1a 00 3f 00 04 00", 4, "1f 00 90 08", 0);
    check_answer(g, "12 01 83 00 ff 00", 255,
                 "00 83 00 0d 02 00 00 09 73 6f 6d 65 2d 6e 61 6d 65", 0);
    check_answer(g, "12 01 b1 00 ff 00", 255, "00 b1 00 3c 00 01", 58);
    check_sense(g, "2a 00 00 00 00 00 00 00 01 00", 512, 0, 7, 0x27, 0);
    gce_stop(g);
}

/* Fill the ring with TEST UNIT READY, two descriptors to a request. */
static void gce_burst(Gce *g)
{
    const int n = QSIZE / 2;
    struct virtio_scsi_cmd_req req = { .lun = { 1, 1, 0x40, 0 } };
    g_autofree struct vring_desc *d = g_new0(struct vring_desc, QSIZE);
    g_autofree uint16_t *ring = g_new0(uint16_t, QSIZE);
    g_autofree uint8_t *resp = g_malloc(n * RESP_SIZE);
    g_autofree bool *seen = g_new0(bool, QSIZE);
    g_autofree struct vring_used_elem *used =
        g_new0(struct vring_used_elem, QSIZE);
    uint16_t first = g->avail;

    memset(resp, 0xff, n * RESP_SIZE);
    qtest_memwrite(g->qts, CMD, &req, sizeof(req));
    qtest_bufwrite(g->qts, RESP, resp, n * RESP_SIZE);
    for (int i = 0; i < n; i++) {
        put_desc(&d[i * 2], CMD, sizeof(req), VRING_DESC_F_NEXT, i * 2 + 1);
        put_desc(&d[i * 2 + 1], RESP + i * RESP_SIZE,
                 sizeof(struct virtio_scsi_cmd_resp), VRING_DESC_F_WRITE, 0);
    }
    for (int i = 0; i < n; i++) {
        ring[(uint16_t)(first + i) % QSIZE] = cpu_to_le16(i * 2);
    }
    qtest_bufwrite(g->qts, RING, d, QSIZE * 16);
    qtest_bufwrite(g->qts, RING_AVAIL + 4, ring, QSIZE * 2);
    g->avail += n;
    qtest_writew(g->qts, RING_AVAIL + 2, g->avail);
    qpci_io_writew(g->dev, g->bar, REG_NOTIFY, 2);
    gce_wait_used(g);

    qtest_bufread(g->qts, RESP, resp, n * RESP_SIZE);
    qtest_bufread(g->qts, RING_USED + 4, used, QSIZE * sizeof(*used));
    for (int i = 0; i < n; i++) {
        struct virtio_scsi_cmd_resp *r = (void *)(resp + i * RESP_SIZE);
        uint32_t id = le32_to_cpu(used[(uint16_t)(first + i) % QSIZE].id);

        g_assert_cmpint(r->response, ==, VIRTIO_SCSI_S_OK);
        g_assert_cmpint(r->status, ==, 0);
        g_assert_cmpint(id, <, QSIZE);
        g_assert_false(seen[id]);
        seen[id] = true;
    }
}

static void test_depth(void)
{
    Gce *g = gce_start_driver(DISK);

    /* Five of them wrap the ring twice and end in the middle of it. */
    for (int i = 0; i < 5; i++) {
        gce_burst(g);
    }
    check_answer(g, "12 00 00 00 05 00", 5, "00 00 06 02 5c", 0);
    gce_stop(g);
}

static void test_migration(void)
{
    Gce *g = gce_start_driver(DISK);
    g_autofree char *state = NULL;
    g_autofree char *uri = NULL;
    g_autofree char *incoming = NULL;
    int fd = g_file_open_tmp("gce-scsi-state.XXXXXX", &state, NULL);

    close(fd);
    uri = g_strdup_printf("file:%s", state);
    gce_burst(g);
    qtest_qmp_assert_success(g->qts, "{ 'execute': 'migrate',"
                             " 'arguments': { 'uri': %s } }", uri);
    for (bool done = false; !done; ) {
        QDict *r = qtest_qmp_assert_success_ref(
            g->qts, "{ 'execute': 'query-migrate' }");
        const char *status = qdict_get_str(r, "status");

        g_assert_cmpstr(status, !=, "failed");
        done = g_str_equal(status, "completed");
        qobject_unref(r);
        g_usleep(10000);
    }
    g_free(g->dev);
    qpci_free_pc(g->bus);
    qtest_quit(g->qts);

    incoming = g_strdup_printf(DISK " -incoming %s", uri);
    g->qts = gce_qemu(g->disk, incoming);
    qtest_qmp_eventwait(g->qts, "RESUME");
    gce_attach(g);

    /* The guest's driver has noticed nothing, and goes on past entry 8192. */
    qpci_io_writew(g->dev, g->bar, REG_QUEUE_SEL, 2);
    g_assert_cmpint(qpci_io_readw(g->dev, g->bar, REG_QUEUE_SIZE), ==, QSIZE);
    g_assert_cmphex(qpci_io_readl(g->dev, g->bar, REG_PFN), ==, RING >> 12);
    gce_burst(g);
    check_sense(g, "00 00 00 00 00 00", 0, 0, 0, 0, 0);
    unlink(state);
    gce_stop(g);
}

static void test_hotplug(void)
{
    Gce *g = gce_start(DISK " -drive file=null-co://,file.read-zeroes=on,"
                       "if=none,id=d2,format=raw");
    struct vring_desc d;
    struct virtio_scsi_event ev = { 0 };
    uint8_t tur[6] = { 0 };
    Answer a;

    /* One buffer for an event. */
    put_desc(&d, DATA + 0x1000, sizeof(ev), VRING_DESC_F_WRITE, 0);
    qtest_memwrite(g->qts, EVENTQ, &d, sizeof(d));
    qtest_writew(g->qts, EVENTQ + QSIZE * 16 + 2, 1);
    gce_driver(g, 1 << VIRTIO_SCSI_F_HOTPLUG);

    qtest_qmp_assert_success(g->qts, "{ 'execute': 'device_add', 'arguments':"
                             " { 'driver': 'gce-pd', 'bus': 's.0',"
                             " 'scsi-id': 2, 'drive': 'd2' } }");
    qtest_memread(g->qts, DATA + 0x1000, &ev, sizeof(ev));
    g_assert_cmphex(le32_to_cpu(ev.event), ==, VIRTIO_SCSI_T_TRANSPORT_RESET);
    g_assert_cmphex(le32_to_cpu(ev.reason), ==, VIRTIO_SCSI_EVT_RESET_RESCAN);
    g_assert_cmpint(ev.lun[1], ==, 2);

    /* Neither the new disk nor the old one has a unit attention for it. */
    for (int target = 1; target <= 2; target++) {
        gce_cmd(g, target, 0, tur, 6, 0, 0, &a);
        g_assert_cmpint(a.response, ==, VIRTIO_SCSI_S_OK);
        g_assert_cmpint(a.status, ==, 0);
    }
    gce_stop(g);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    if (!qtest_has_device("gce-scsi")) {
        return g_test_run();
    }
    qtest_add_func("/gce-scsi/pci", test_pci);
    qtest_add_func("/gce-scsi/registers", test_registers);
    qtest_add_func("/gce-scsi/identity", test_identity);
    qtest_add_func("/gce-scsi/refused", test_refused);
    qtest_add_func("/gce-scsi/targets", test_targets);
    qtest_add_func("/gce-scsi/data", test_data);
    qtest_add_func("/gce-scsi/read-only", test_read_only);
    qtest_add_func("/gce-scsi/depth", test_depth);
    qtest_add_func("/gce-scsi/migration", test_migration);
    qtest_add_func("/gce-scsi/hotplug", test_hotplug);
    return g_test_run();
}
