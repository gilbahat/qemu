/*
 * Google Compute Engine SCSI controller and persistent disk device models
 *
 * Copyright (c) 2026 Contributors as noted in the AUTHORS file
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * On the machine families that do not present NVMe -- E2, N1, N2, N2D --
 * Google Compute Engine attaches persistent disks to one virtio-scsi
 * controller. It is an old-fashioned one: it has the legacy interface only,
 * and its queues have 16384 entries, sixteen times what QEMU's virtio-scsi
 * will agree to. A guest driver that allocates rings of a size it chose, or
 * that looks for virtio capabilities, works under QEMU and not there. The
 * disks differ from scsi-hd as well, mostly by refusing more.
 *
 *   -device gce-scsi,id=scsi
 *   -device gce-pd,bus=scsi.0,scsi-id=1,drive=boot
 *
 * There is no published driver or specification to write this from, because
 * the guest side is plain virtio-scsi. It is written from what the device
 * answered on two running instances, an E2 and an N2D, in December 2026; the
 * two did not differ. The answers are the constants below, and
 * docs/system/devices/scsi/gce-scsi.rst has the full record, with what was not
 * observed.
 *
 * Both models are thin. gce-scsi is virtio-scsi with other limits, and gce-pd
 * is scsi-hd behind a filter: what identifies the disk is answered here byte
 * for byte, what Google refuses is refused here, and only commands that move
 * or discard data, or that carry nothing at all, reach scsi-disk.c. Commands
 * that nobody tried on the real device are refused, so that the model errs on
 * the unkind side.
 */

#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "qemu/error-report.h"
#include "qemu/module.h"
#include "qapi/error.h"
#include "hw/core/hotplug.h"
#include "hw/core/qdev-properties.h"
#include "hw/pci/msix.h"
#include "hw/scsi/scsi.h"
#include "hw/virtio/virtio-access.h"
#include "hw/virtio/virtio-pci.h"
#include "hw/virtio/virtio-scsi.h"
#include "qom/object.h"
#include "scsi/constants.h"
#include "scsi/utils.h"
#include "system/block-backend.h"

/* The controller, as a virtio device */

#define TYPE_GCE_SCSI_DEVICE "gce-scsi-device"
OBJECT_DECLARE_TYPE(GceScsiDevice, GceScsiDeviceClass, GCE_SCSI_DEVICE)

#define GCE_SCSI_QUEUE_SIZE     16384
#define GCE_SCSI_SEG_MAX        64
#define GCE_SCSI_MAX_SECTORS    512
#define GCE_SCSI_CMD_PER_LUN    256
/* An event is 16 bytes, and Linux gives it buffers of 16 all the same. */
#define GCE_SCSI_EVENT_SIZE     32
#define GCE_SCSI_MAX_CHANNEL    1
#define GCE_SCSI_MAX_TARGET     253
#define GCE_SCSI_MAX_LUN        1
/* What is left of the 64 bytes of ports after 24 of registers */
#define GCE_SCSI_CONFIG_SIZE    40

/*
 * Everything it offers. No indirect descriptors, so a request takes as many
 * entries of the ring as it has segments; no ANY_LAYOUT; and not bit 30,
 * which QEMU's legacy devices set to catch drivers that accept every bit.
 */
#define GCE_SCSI_FEATURES       ((1ULL << VIRTIO_SCSI_F_HOTPLUG) | \
                                 (1ULL << VIRTIO_SCSI_F_CHANGE) | \
                                 (1ULL << VIRTIO_RING_F_EVENT_IDX))

struct GceScsiDevice {
    VirtIOSCSI parent_obj;
    SCSIBusInfo bus_info;
    uint16_t max_channel;
};

struct GceScsiDeviceClass {
    VirtioDeviceClass parent_class;
    DeviceRealize parent_realize;
    void (*parent_get_config)(VirtIODevice *vdev, uint8_t *config);
    uint64_t (*parent_get_features)(VirtIODevice *vdev, uint64_t features,
                                    Error **errp);
    void (*parent_plug)(const HotplugHandler *hotplug_dev, DeviceState *dev,
                        Error **errp);
};

static uint64_t gce_scsi_get_features(VirtIODevice *vdev, uint64_t features,
                                      Error **errp)
{
    GceScsiDeviceClass *gc = GCE_SCSI_DEVICE_GET_CLASS(vdev);

    return gc->parent_get_features(vdev, features, errp) & GCE_SCSI_FEATURES;
}

static void gce_scsi_get_config(VirtIODevice *vdev, uint8_t *config)
{
    GceScsiDeviceClass *gc = GCE_SCSI_DEVICE_GET_CLASS(vdev);
    VirtIOSCSIConfig *scsiconf = (VirtIOSCSIConfig *)config;

    gc->parent_get_config(vdev, config);
    virtio_stl_p(vdev, &scsiconf->seg_max, GCE_SCSI_SEG_MAX);
    virtio_stl_p(vdev, &scsiconf->event_info_size, GCE_SCSI_EVENT_SIZE);
    virtio_stw_p(vdev, &scsiconf->max_channel,
                 GCE_SCSI_DEVICE(vdev)->max_channel);
    virtio_stw_p(vdev, &scsiconf->max_target, GCE_SCSI_MAX_TARGET);
    virtio_stl_p(vdev, &scsiconf->max_lun, GCE_SCSI_MAX_LUN);
}

static void gce_scsi_plug(const HotplugHandler *hotplug_dev, DeviceState *dev,
                          Error **errp)
{
    GceScsiDeviceClass *gc = GCE_SCSI_DEVICE_GET_CLASS(hotplug_dev);
    VirtIOSCSI *s = VIRTIO_SCSI(hotplug_dev);

    gc->parent_plug(hotplug_dev, dev, errp);

    /*
     * The guest gets the event and nothing else: a disk attached to a running
     * instance raises no unit attention, on itself or on its neighbours.
     */
    s->bus.unit_attention = SENSE_CODE(NO_SENSE);
}

static void gce_scsi_realize(DeviceState *dev, Error **errp)
{
    ERRP_GUARD();
    GceScsiDeviceClass *gc = GCE_SCSI_DEVICE_GET_CLASS(dev);
    GceScsiDevice *g = GCE_SCSI_DEVICE(dev);
    VirtIODevice *vdev = VIRTIO_DEVICE(dev);
    VirtIOSCSI *s = VIRTIO_SCSI(dev);

    gc->parent_realize(dev, errp);
    if (*errp) {
        return;
    }

    /* Zeroes after the structure to the end of the BAR, and not ones. */
    vdev->config = g_realloc(vdev->config, GCE_SCSI_CONFIG_SIZE);
    memset(vdev->config, 0, GCE_SCSI_CONFIG_SIZE);
    vdev->config_len = GCE_SCSI_CONFIG_SIZE;

    g->bus_info = *s->bus.info;
    /* The bus keeps its one channel: a request has no field to name another. */
    g->bus_info.max_target = GCE_SCSI_MAX_TARGET;
    g->bus_info.max_lun = GCE_SCSI_MAX_LUN;
    s->bus.info = &g->bus_info;
}

static void gce_scsi_instance_init(Object *obj)
{
    VirtIOSCSICommon *vs = VIRTIO_SCSI_COMMON(obj);

    vs->deep_queues = true;
    vs->exact_lun = true;
    vs->clip_answers = true;
    vs->conf.num_queues = 1;
    vs->conf.virtqueue_size = GCE_SCSI_QUEUE_SIZE;
    vs->conf.max_sectors = GCE_SCSI_MAX_SECTORS;
    vs->conf.cmd_per_lun = GCE_SCSI_CMD_PER_LUN;
}

/*
 * The one number that can be changed, for the sake of firmware. EDK2's
 * VirtioScsiDxe takes a controller whose max_channel is 0 and no other, so the
 * stock build does not boot from this device as Google presents it; theirs
 * evidently differs. max_channel=0 is for use with stock EDK2.
 */
static const Property gce_scsi_properties[] = {
    DEFINE_PROP_UINT16("max_channel", GceScsiDevice, max_channel,
                       GCE_SCSI_MAX_CHANNEL),
};

static void gce_scsi_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    VirtioDeviceClass *vdc = VIRTIO_DEVICE_CLASS(klass);
    HotplugHandlerClass *hc = HOTPLUG_HANDLER_CLASS(klass);
    GceScsiDeviceClass *gc = GCE_SCSI_DEVICE_CLASS(klass);

    device_class_set_props(dc, gce_scsi_properties);
    /* Only as part of the PCI function below. */
    dc->user_creatable = false;

    gc->parent_realize = vdc->realize;
    gc->parent_get_config = vdc->get_config;
    gc->parent_get_features = vdc->get_features;
    gc->parent_plug = hc->plug;
    vdc->realize = gce_scsi_realize;
    vdc->get_config = gce_scsi_get_config;
    vdc->get_features = gce_scsi_get_features;
    hc->plug = gce_scsi_plug;
}

/* The controller, as a PCI function */

#define TYPE_GCE_SCSI "gce-scsi"
OBJECT_DECLARE_SIMPLE_TYPE(GceScsiPCI, GCE_SCSI)

/* Vectors, table and pending bits all fit in a BAR of 128 bytes. */
#define GCE_SCSI_VECTORS        4
#define GCE_SCSI_MSIX_BAR       1
#define GCE_SCSI_MSIX_BAR_SIZE  128
#define GCE_SCSI_MSIX_PBA       0
#define GCE_SCSI_MSIX_TABLE     8
#define GCE_SCSI_MSIX_CAP       0x80

struct GceScsiPCI {
    VirtIOPCIProxy parent_obj;
    GceScsiDevice vdev;
};

static const Property gce_scsi_pci_properties[] = {
    DEFINE_PROP_BIT("ioeventfd", VirtIOPCIProxy, flags,
                    VIRTIO_PCI_FLAG_USE_IOEVENTFD_BIT, true),
};

static void gce_scsi_pci_realize(VirtIOPCIProxy *proxy, Error **errp)
{
    ERRP_GUARD();
    PCIDevice *pci_dev = &proxy->pci_dev;
    DeviceState *vdev = DEVICE(&GCE_SCSI(proxy)->vdev);
    int ret;

    if (DEVICE(proxy)->id) {
        g_autofree char *bus_name =
            g_strdup_printf("%s.0", DEVICE(proxy)->id);

        virtio_device_set_child_bus_name(VIRTIO_DEVICE(vdev), bus_name);
    }

    /* No vectors yet, or virtio-pci lays out an MSI-X BAR of its own. */
    proxy->nvectors = 0;
    qdev_realize(vdev, BUS(&proxy->bus), errp);
    if (*errp) {
        return;
    }

    /* The exclusive BAR, because that is what virtio-pci tears down. */
    memory_region_init(&pci_dev->msix_exclusive_bar, OBJECT(proxy),
                       "gce-scsi-msix", GCE_SCSI_MSIX_BAR_SIZE);
    ret = msix_init(pci_dev, GCE_SCSI_VECTORS,
                    &pci_dev->msix_exclusive_bar, GCE_SCSI_MSIX_BAR,
                    GCE_SCSI_MSIX_TABLE,
                    &pci_dev->msix_exclusive_bar, GCE_SCSI_MSIX_BAR,
                    GCE_SCSI_MSIX_PBA, GCE_SCSI_MSIX_CAP, errp);
    if (ret == -ENOTSUP) {
        /* As other virtio devices: this machine has only INTx. */
        error_free(*errp);
        *errp = NULL;
        return;
    }
    if (ret < 0) {
        return;
    }
    pci_register_bar(pci_dev, GCE_SCSI_MSIX_BAR, PCI_BASE_ADDRESS_SPACE_MEMORY,
                     &pci_dev->msix_exclusive_bar);
    proxy->nvectors = GCE_SCSI_VECTORS;
}

static void gce_scsi_pci_instance_init(Object *obj)
{
    VirtIOPCIProxy *proxy = VIRTIO_PCI(obj);
    GceScsiPCI *dev = GCE_SCSI(obj);

    virtio_pci_disable_modern(proxy);
    proxy->disable_legacy = ON_OFF_AUTO_OFF;

    /*
     * Not virtio_instance_init_common(): that would make properties of the
     * numbers that this device exists to fix, bar one.
     */
    object_initialize_child(obj, "virtio-backend", &dev->vdev,
                            TYPE_GCE_SCSI_DEVICE);
    object_property_add_alias(obj, "iothread", OBJECT(&dev->vdev), "iothread");
    object_property_add_alias(obj, "max_channel", OBJECT(&dev->vdev),
                              "max_channel");
}

static void gce_scsi_pci_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    PCIDeviceClass *k = PCI_DEVICE_CLASS(klass);
    VirtioPCIClass *vk = VIRTIO_PCI_CLASS(klass);

    dc->desc = "Google Compute Engine SCSI controller";
    /* Or bootindex would name it by numbers, which firmware does not match. */
    dc->fw_name = "scsi";
    set_bit(DEVICE_CATEGORY_STORAGE, dc->categories);
    device_class_set_props(dc, gce_scsi_pci_properties);
    vk->realize = gce_scsi_pci_realize;
    k->vendor_id = PCI_VENDOR_ID_REDHAT_QUMRANET;
    k->device_id = PCI_DEVICE_ID_VIRTIO_SCSI;
    k->revision = 0;
    /* Not a storage controller, by its class code: it does not say. */
    k->class_id = PCI_CLASS_NOT_DEFINED;
}

/* The disk */

#define TYPE_GCE_PD "gce-pd"

/* Larger transfers are refused, not split. */
#define GCE_PD_MAX_BLOCKS       512
#define GCE_PD_BLOCK_SIZE       512
#define GCE_PD_PHYS_BLOCK_SIZE  4096
/* What a pd-standard says. A pd-balanced says 1, for not rotating. */
#define GCE_PD_ROTATION_RATE    0x0401
/* The service action of MAINTENANCE IN that it has */
#define GCE_PD_REPORT_OPCODES   0x0c
/* 8 bytes of header and one descriptor of 16 */
#define GCE_PD_UNMAP_MIN        24

typedef struct GcePDReq {
    SCSIRequest req;
    SCSISense refuse;       /* key is NO_SENSE for a command answered here */
    int len;
    uint8_t buf[256];
} GcePDReq;

static uint64_t gce_pd_blocks(SCSIDevice *d)
{
    uint64_t sectors;

    blk_get_geometry(d->conf.blk, &sectors);
    return sectors;
}

static int gce_pd_inquiry(SCSIDevice *d, const uint8_t *cdb, uint8_t *out)
{
    /* SAM-4, SPC-4 and SBC-3 */
    static const uint8_t descriptors[] = { 0x00, 0x80, 0x04, 0x61, 0x04, 0xc0 };
    static const uint8_t pages[] = { 0x00, 0x80, 0x83, 0xb0, 0xb1, 0xb2 };
    uint64_t blocks;

    if (cdb[1] & ~1) {
        return -1;
    }
    if (!(cdb[1] & 1)) {
        if (cdb[2]) {
            return -1;
        }
        out[2] = 6;
        out[3] = 2;
        out[4] = 0x5c;          /* though 0x5b bytes follow */
        out[7] = 2;
        memcpy(out + 8, "Google  PersistentDisk  1   ", 28);
        memcpy(out + 58, descriptors, sizeof(descriptors));
        return 96;
    }

    out[1] = cdb[2];
    switch (cdb[2]) {
    case 0x00:
        out[3] = sizeof(pages);
        memcpy(out + 4, pages, sizeof(pages));
        break;
    case 0x80:
        /* There is a serial number page, and it is blank. */
        out[3] = 20;
        memset(out + 4, ' ', 20);
        break;
    case 0x83: {
        /* The name the disk was attached under, which udev makes links of. */
        g_autofree char *name =
            object_property_get_str(OBJECT(d), "device_id", NULL);
        size_t len = strlen(name);

        out[3] = 4 + len;
        out[4] = 2;             /* ASCII */
        out[7] = len;
        memcpy(out + 8, name, len);
        break;
    }
    case 0xb0:
        /* Both limits on discarding are the size of the disk. */
        blocks = gce_pd_blocks(d);
        out[3] = 0x3c;
        out[4] = 1;                                     /* WSNZ */
        stl_be_p(out + 8, GCE_PD_MAX_BLOCKS);
        stl_be_p(out + 20, MIN(blocks, UINT32_MAX));    /* unmap, blocks */
        stl_be_p(out + 24, 1);                          /* and descriptors */
        stq_be_p(out + 36, blocks);                     /* write same */
        break;
    case 0xb1:
        out[3] = 0x3c;
        stw_be_p(out + 4, object_property_get_uint(OBJECT(d), "rotation_rate",
                                                   &error_abort));
        break;
    case 0xb2:
        out[3] = 4;
        out[5] = 0x84;                                  /* LBPU, LBPRZ */
        break;
    default:
        return -1;
    }
    return out[3] + 4;
}

static int gce_pd_mode_sense(SCSIDevice *d, const uint8_t *cdb, uint8_t *out,
                             SCSISense *sense)
{
    bool dbd = cdb[1] & 8;
    uint8_t *p = out + 4;

    /* The caching page is the only one, by itself or as all of them. */
    if ((cdb[2] & 0x3f) != 0x08 && (cdb[2] & 0x3f) != 0x3f) {
        return -1;
    }
    if (cdb[3] && !((cdb[2] & 0x3f) == 0x3f && cdb[3] == 0xff)) {
        return -1;
    }
    if (cdb[2] >> 6 == 3) {
        *sense = SENSE_CODE(SAVING_PARAMS_NOT_SUPPORTED);
        return -1;
    }

    out[2] = 0x10 | (blk_is_writable(d->conf.blk) ? 0 : 0x80);  /* DPOFUA, WP */
    if (!dbd) {
        out[3] = 8;
        stw_be_p(p + 6, GCE_PD_BLOCK_SIZE);
        p += 8;
    }
    p[0] = 0x08;
    p[1] = 18;
    if (cdb[2] >> 6 != 1) {     /* nothing in it can be changed */
        p[2] = 0x04;            /* WCE */
        p[12] = 1;              /* one cache segment */
    }
    p += 20;
    out[0] = p - out - 1;
    return p - out;
}

static int gce_pd_report_opcodes(const uint8_t *cdb, uint8_t *out)
{
    /* It knows how to describe one command. */
    static const uint8_t write_same_16[] = {
        0x00, 0x03, 0x00, 0x10,
        WRITE_SAME_16, 0xf8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x1f, 0xff,
    };

    if ((cdb[2] & 7) != 1) {
        return -1;
    }
    if (cdb[3] != WRITE_SAME_16) {
        return 4;
    }
    memcpy(out, write_same_16, sizeof(write_same_16));
    return sizeof(write_same_16);
}

/* Returns the length of the answer, or -1 with the reason in *sense. */
static int gce_pd_answer(SCSIDevice *d, const uint8_t *cdb, uint8_t *out,
                         SCSISense *sense)
{
    uint64_t last;

    *sense = SENSE_CODE(INVALID_FIELD);
    switch (cdb[0]) {
    case INQUIRY:
        return gce_pd_inquiry(d, cdb, out);
    case MODE_SENSE:
        return gce_pd_mode_sense(d, cdb, out, sense);
    case MAINTENANCE_IN:
        return gce_pd_report_opcodes(cdb, out);
    case REQUEST_SENSE:
        if (cdb[1] & 1) {
            return -1;
        }
        /* virtio-scsi has delivered any sense along with the response. */
        out[0] = 0x70;
        out[7] = 10;
        return 18;
    case REPORT_LUNS:
        if (cdb[2] > 2) {
            return -1;
        }
        if (cdb[2] == 1) {
            return 8;           /* no well-known logical units */
        }
        out[3] = 8;
        return 16;
    case READ_CAPACITY_10:
    case SERVICE_ACTION_IN_16:
        last = gce_pd_blocks(d) - 1;
        d->max_lba = last;      /* as scsi-disk does, after a resize */
        if (cdb[0] == READ_CAPACITY_10) {
            stl_be_p(out, MIN(last, UINT32_MAX));
            stl_be_p(out + 4, GCE_PD_BLOCK_SIZE);
            return 8;
        }
        stq_be_p(out, last);
        stl_be_p(out + 8, GCE_PD_BLOCK_SIZE);
        out[13] = 3;            /* 8 blocks to a physical one */
        out[14] = 0xc0;         /* LBPME, LBPRZ */
        return 32;
    default:
        g_assert_not_reached();
    }
}

static int32_t gce_pd_send_command(SCSIRequest *req, uint8_t *cdb)
{
    GcePDReq *r = DO_UPCAST(GcePDReq, req, req);
    SCSISense sense = r->refuse;
    int len = -1;

    if (sense.key == NO_SENSE) {
        len = gce_pd_answer(req->dev, cdb, r->buf, &sense);
    }
    if (len < 0) {
        scsi_req_build_sense(req, sense);
        scsi_req_complete(req, CHECK_CONDITION);
        return 0;
    }
    r->len = MIN(len, req->cmd.xfer);
    if (!r->len) {
        scsi_req_complete(req, GOOD);
    }
    return r->len;
}

static void gce_pd_read_data(SCSIRequest *req)
{
    GcePDReq *r = DO_UPCAST(GcePDReq, req, req);
    int len = r->len;

    if (len) {
        r->len = 0;
        scsi_req_data(req, len);
    } else {
        scsi_req_complete(req, GOOD);
    }
}

static uint8_t *gce_pd_get_buf(SCSIRequest *req)
{
    return DO_UPCAST(GcePDReq, req, req)->buf;
}

static const SCSIReqOps gce_pd_reqops = {
    .size         = sizeof(GcePDReq),
    .send_command = gce_pd_send_command,
    .read_data    = gce_pd_read_data,
    .get_buf      = gce_pd_get_buf,
};

typedef enum GcePDAction {
    GCE_PD_ANSWER,              /* by gce_pd_answer() */
    GCE_PD_PASS,                /* to scsi-disk.c */
    GCE_PD_REFUSE,
} GcePDAction;

static GcePDAction gce_pd_classify(const uint8_t *cdb, SCSISense *refuse)
{
    *refuse = SENSE_CODE(NO_SENSE);

    switch (cdb[0]) {
    case READ_10:
    case READ_16:
    case WRITE_10:
    case WRITE_16:
    case VERIFY_10:
    case VERIFY_16:
        if (cdb[1] & 0xe0) {    /* RDPROTECT and its like */
            *refuse = SENSE_CODE(INVALID_FIELD);
            return GCE_PD_REFUSE;
        }
        break;
    default:
        break;
    }

    switch (cdb[0]) {
    case INQUIRY:
    case MODE_SENSE:
    case READ_CAPACITY_10:
    case REPORT_LUNS:
    case REQUEST_SENSE:
        return GCE_PD_ANSWER;
    case SERVICE_ACTION_IN_16:
        if ((cdb[1] & 0x1f) == SAI_READ_CAPACITY_16) {
            return GCE_PD_ANSWER;
        }
        break;
    case MAINTENANCE_IN:
        if ((cdb[1] & 0x1f) == GCE_PD_REPORT_OPCODES) {
            return GCE_PD_ANSWER;
        }
        break;

    case READ_6:
    case READ_10:
    case READ_16:
    case WRITE_6:
    case WRITE_10:
    case WRITE_16:
        if (scsi_data_cdb_xfer((uint8_t *)cdb) > GCE_PD_MAX_BLOCKS) {
            *refuse = SENSE_CODE(INVALID_FIELD);
            return GCE_PD_REFUSE;
        }
        return GCE_PD_PASS;
    case UNMAP:
        if (lduw_be_p(cdb + 7) < GCE_PD_UNMAP_MIN) {
            *refuse = SENSE_CODE(INVALID_PARAM_LEN);
            return GCE_PD_REFUSE;
        }
        return GCE_PD_PASS;
    case WRITE_SAME_16:
        if (cdb[1] & 1) {       /* NDOB */
            *refuse = SENSE_CODE(INVALID_FIELD);
            return GCE_PD_REFUSE;
        }
        return GCE_PD_PASS;
    case VERIFY_10:
    case VERIFY_16:
        if (cdb[1] & 6) {       /* BYTCHK */
            *refuse = SENSE_CODE(INVALID_FIELD);
            return GCE_PD_REFUSE;
        }
        return GCE_PD_PASS;
    case TEST_UNIT_READY:
    case RESERVE:
    case RELEASE:
    case SYNCHRONIZE_CACHE:
        return GCE_PD_PASS;
    default:
        break;
    }

    *refuse = SENSE_CODE(INVALID_OPCODE);
    return GCE_PD_REFUSE;
}

static int gce_pd_parse_cdb(SCSIDevice *d, SCSICommand *cmd, uint8_t *buf,
                            size_t buf_len, void *hba_private)
{
    SCSISense refuse;
    int ret = scsi_req_parse_cdb(d, cmd, buf, buf_len);

    if (!ret && gce_pd_classify(buf, &refuse) == GCE_PD_REFUSE) {
        /* Refused whatever data came with it, not failed as an overrun. */
        cmd->xfer = 0;
        cmd->mode = SCSI_XFER_NONE;
    }
    return ret;
}

static SCSIRequest *gce_pd_alloc_req(SCSIDevice *d, uint32_t tag, uint32_t lun,
                                     uint8_t *buf, void *hba_private)
{
    SCSISense refuse;
    SCSIRequest *req;

    if (gce_pd_classify(buf, &refuse) == GCE_PD_PASS) {
        ObjectClass *klass = object_get_class(OBJECT(d));
        ObjectClass *parent = object_class_get_parent(klass);

        return SCSI_DEVICE_CLASS(parent)->alloc_req(d, tag, lun, buf,
                                                    hba_private);
    }
    req = scsi_req_alloc(&gce_pd_reqops, d, tag, lun, hba_private);
    DO_UPCAST(GcePDReq, req, req)->refuse = refuse;
    return req;
}

static void gce_pd_realize(SCSIDevice *d, Error **errp)
{
    ERRP_GUARD();
    ObjectClass *parent = object_class_get_parent(object_get_class(OBJECT(d)));
    g_autofree char *name =
        object_property_get_str(OBJECT(d), "device_id", NULL);

    if (d->id == 0 || d->lun != 0) {
        error_setg(errp, "gce-pd: targets are numbered from 1, each with "
                   "LUN 0 only");
        error_append_hint(errp, "Give the disk scsi-id=1 or higher\n");
        return;
    }
    if (!name || !*name) {
        /* The name a disk gets when it is attached without one. */
        g_autofree char *def = g_strdup_printf("persistent-disk-%d", d->id - 1);

        object_property_set_str(OBJECT(d), "device_id", def, &error_abort);
    } else if (strlen(name) > 63) {
        error_setg(errp, "gce-pd: device_id is longer than 63 characters");
        return;
    }
    SCSI_DEVICE_CLASS(parent)->realize(d, errp);
    if (*errp) {
        return;
    }
    if (d->blocksize != GCE_PD_BLOCK_SIZE) {
        error_setg(errp, "gce-pd: logical_block_size must be %d",
                   GCE_PD_BLOCK_SIZE);
        SCSI_DEVICE_CLASS(parent)->unrealize(d);
    }
}

static void gce_pd_reset(DeviceState *dev)
{
    ObjectClass *klass = object_get_class(OBJECT(dev));
    ObjectClass *parent = object_class_get_parent(klass);

    DEVICE_CLASS(parent)->legacy_reset(dev);
    /* No unit attention follows a reset of the logical unit. */
    SCSI_DEVICE(dev)->unit_attention = SENSE_CODE(NO_SENSE);
}

static void gce_pd_instance_init(Object *obj)
{
    SCSIDevice *d = SCSI_DEVICE(obj);

    d->conf.logical_block_size = GCE_PD_BLOCK_SIZE;
    d->conf.physical_block_size = GCE_PD_PHYS_BLOCK_SIZE;
    object_property_set_uint(obj, "rotation_rate", GCE_PD_ROTATION_RATE,
                             &error_abort);
}

static void gce_pd_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    SCSIDeviceClass *sc = SCSI_DEVICE_CLASS(klass);

    dc->desc = "Google Compute Engine persistent disk";
    device_class_set_legacy_reset(dc, gce_pd_reset);
    sc->realize = gce_pd_realize;
    sc->parse_cdb = gce_pd_parse_cdb;
    sc->alloc_req = gce_pd_alloc_req;
    sc->own_target_commands = true;
}

static const TypeInfo gce_scsi_types[] = {
    {
        .name          = TYPE_GCE_SCSI_DEVICE,
        .parent        = TYPE_VIRTIO_SCSI,
        .instance_size = sizeof(GceScsiDevice),
        .instance_init = gce_scsi_instance_init,
        .class_size    = sizeof(GceScsiDeviceClass),
        .class_init    = gce_scsi_class_init,
    }, {
        .name          = TYPE_GCE_SCSI,
        .parent        = TYPE_VIRTIO_PCI,
        .instance_size = sizeof(GceScsiPCI),
        .instance_init = gce_scsi_pci_instance_init,
        .class_init    = gce_scsi_pci_class_init,
        .interfaces    = (const InterfaceInfo[]) {
            { INTERFACE_CONVENTIONAL_PCI_DEVICE },
            { }
        },
    }, {
        .name          = TYPE_GCE_PD,
        .parent        = "scsi-hd",
        .instance_init = gce_pd_instance_init,
        .class_init    = gce_pd_class_init,
    },
};

DEFINE_TYPES(gce_scsi_types)
