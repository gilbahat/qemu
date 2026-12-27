.. SPDX-License-Identifier: GPL-2.0-or-later

Google Compute Engine SCSI controller and persistent disk
=========================================================

``gce-scsi`` and ``gce-pd`` are models of the disks that Google Compute Engine
gives to E2, N1, N2 and N2D instances, for developing and testing guest drivers
without an instance. Other machine families have their disks on NVMe.

.. code-block:: console

  -device gce-scsi,id=scsi \
  -drive file=data.img,if=none,id=data,format=raw \
  -device gce-pd,bus=scsi.0,scsi-id=2,drive=data

The controller is a legacy virtio-scsi one, and the disk is reached with SCSI
commands, so both are built on QEMU's virtio-scsi and scsi-hd. They exist
because those two are kinder than the real thing: a driver can work with them
and fail at Google.

``gce-scsi`` properties:

``max_channel`` (default 1)
  What the configuration space says. See `Firmware`_ for why it can be changed.

``iothread``, ``ioeventfd``
  As for ``virtio-scsi-pci``.

``gce-pd`` properties, besides those of ``scsi-hd``:

``scsi-id``
  Google numbers targets from 1, with the boot disk first, and each target has
  LUN 0 only. Target 0 and other LUNs are refused.

``device_id``
  The name the disk was attached under, which udev's rules make
  ``/dev/disk/by-id/google-*`` links of. The default is ``persistent-disk-N``,
  where N is one less than the target.

``rotation_rate``
  1025 by default, which is what ``pd-standard`` says; ``pd-balanced`` says 1.

The ``vendor``, ``product``, ``ver``, ``serial`` and ``wwn`` properties have no
effect, because these disks do not differ in them.

What was observed
-----------------

All of this was read in December 2026 from Linux guests on one E2 and one N2D
instance, which gave the same answers. No specification of the device is
published.

PCI function
  ``1af4:1004``, subsystem ``1af4:0008``, class code 0, revision 0, INTA. It is
  conventional PCI, with neither virtio nor power management capabilities; the
  only capability is MSI-X, at 0x80. BAR 0 is 64 bytes of I/O ports, and BAR 1
  is 128 bytes of memory with the pending bits at 0 and a table of 4 vectors
  at 8.

Registers
  The host features are 0x20000006: hotplug, change and event index. In
  particular there are no indirect descriptors. Queues 0, 1 and 2 have 16384
  entries each, which a legacy driver cannot reduce, and there are no others.

Configuration space
  ==================  ====
  num_queues             1
  seg_max               64
  max_sectors          512
  cmd_per_lun          256
  event_info_size       32
  sense_size            96
  cdb_size              32
  max_channel            1
  max_target           253
  max_lun                1
  ==================  ====

Targets
  A request to a target that has no disk, or to LUN 1 of one that has, gets the
  response ``VIRTIO_SCSI_S_BAD_TARGET``. A disk attached to a running instance
  gets the next target that was never used. There is no unit attention after
  that, nor after a reset of the logical unit.

Short buffers
  An allocation length larger than the buffer that came with the command is no
  error: REPORT LUNS with 4096, and 255 bytes to put it in, was answered.

INQUIRY
  96 bytes: ``00 00 06 02 5c 00 00 02``, ``Google``, ``PersistentDisk``, ``1``,
  and at 58 the version descriptors ``0080 0461 04c0``. The pages are:

  ==== =====================================================================
  00   ``00 80 83 b0 b1 b2``
  80   20 spaces
  83   one designator, ``02 00 00 len`` and the name the disk has on the
       instance
  b0   WSNZ; at most 512 blocks to a transfer; at most one unmap descriptor;
       as many blocks to unmap, and to write the same, as the disk has
  b1   ``04 01`` or ``00 01``
  b2   ``00 84 00 00``: unmap, and unmapped blocks read as zeroes
  ==== =====================================================================

MODE SENSE(6)
  Has the caching page only, as page 8 or in 3f: ``08 12 04``, with 1 for the
  number of cache segments and nothing changeable. The header has DPOFUA, and
  WP for a disk attached read-only. The block descriptor gives no number of
  blocks. Saved values: "saving parameters not supported".

READ CAPACITY
  Blocks of 512 bytes, 8 to a physical one, LBPME and LBPRZ.

REPORT LUNS
  LUN 0 for selections 0 and 2, an empty list for 1, an error for 3.

REPORT SUPPORTED OPERATION CODES
  Reporting option 1 only, and it describes only WRITE SAME(16):
  ``00 03 00 10 93 f8`` ... ``1f ff``. For all others the answer is four zeroes,
  whether the disk has the command or not.

Other commands that work
  TEST UNIT READY, REQUEST SENSE (fixed format only), READ(6), (10) and (16),
  WRITE(10) and (16), VERIFY(10) and (16) without BYTCHK, SYNCHRONIZE CACHE(10),
  UNMAP, WRITE SAME(16) without NDOB, RESERVE(6) and RELEASE(6).

Invalid command operation code
  READ(12), WRITE(12), VERIFY(12), all of WRITE AND VERIFY, WRITE SAME(10),
  COMPARE AND WRITE, SYNCHRONIZE CACHE(16), MODE SENSE(10), MODE SELECT(6) and
  (10), RESERVE(10), RELEASE(10), PERSISTENT RESERVE IN and OUT, LOG SENSE,
  SEND DIAGNOSTIC, START STOP UNIT, PREVENT ALLOW MEDIUM REMOVAL, SEEK(10),
  GET LBA STATUS, REPORT TARGET PORT GROUPS, READ DEFECT DATA(10), READ BUFFER.

Other errors
  A transfer of more than 512 blocks is an invalid field, as is RDPROTECT. UNMAP
  without a descriptor is a parameter list length error. A write to a disk
  attached read-only is write protected.

What was not observed
---------------------

The models choose, and may be wrong, in these:

- commands nobody tried are refused as invalid operation codes;
- WRITE(6) works like READ(6), and the limit of 512 blocks, tried with
  READ(10), holds for every read and write;
- a disk of more than 2\ :sup:`32` blocks gives the largest number it can for
  the blocks to unmap;
- a request with more than ``seg_max`` segments, or with indirect descriptors
  that were not offered, is served as QEMU's virtio-scsi does;
- a read of more blocks than the buffer holds gets ``VIRTIO_SCSI_S_OVERRUN``;
- after a disk has been resized the guest gets QEMU's event and unit attention;
- the instances' first reset was not watched, so that nothing follows it is
  taken from what follows a reset of the logical unit.

Firmware
--------

Compute Engine has firmware of its own. The builds in QEMU do not boot from
these devices:

- EDK2 rejects a controller whose ``max_channel`` is not 0, and a disk without
  MODE SENSE(10);
- SeaBIOS does not take a queue of 16384 entries.

To test a guest that must find its boot disk behind the controller, set
``max_channel`` to 0 and give EDK2 a ``scsi-hd`` as target 1, with ``gce-pd`` for
the others:

.. code-block:: console

  -device gce-scsi,id=scsi,max_channel=0 \
  -device scsi-hd,bus=scsi.0,scsi-id=1,drive=boot,bootindex=1 \
  -device gce-pd,bus=scsi.0,scsi-id=2,drive=data
