tests = []

minilib_dir = meson.current_source_dir() / '..' / '..' / 'minilib'
minilib_printf = files(minilib_dir / 'printf.c')[0]
link_script = files('kernel.ld')[0]
boot = files('boot.S')[0]
cflags = ['-nostdlib',
          '-ffreestanding',
          '-Wa,--noexecstack',
          '-I', minilib_dir, minilib_printf, boot,
          '-Wl,-T', link_script]
qemu_base_args = ['-display', 'none',
                  '-semihosting-config', 'enable=on',
                  '-kernel']
qemu_def_args = ['-M', 'virt', '-cpu', 'max', qemu_base_args]

# Multi arch tests - add cflags only once per src
multi_src = []
foreach t: tcg_tests['multiarch-softmmu']['tests']
  foreach src, setup: t
    new_cflags = cflags
    if fs.stem(src) == 'memory'
      new_cflags += '-DCHECK_UNALIGNED=1'
    endif
    if src not in multi_src
      setup += {'cflags': [new_cflags]}
      multi_src += src
    endif
    tests += {src: setup + {'qemu_args': qemu_def_args}}
  endforeach
endforeach

tests += {
  '../../multiarch/system/memory.c': {
    'exe_name': 'memory-sve',
    'cc_feat': 'sve',
    'cflags': [cflags, '-DCHECK_UNALIGNED=1', '-O3'],
    'qemu_args': qemu_def_args,
  },
}

tests += {
  'asid2.c': {'cflags': cflags, 'qemu_args': qemu_def_args},
  'feat-xs.c': {'cflags': cflags, 'qemu_args': qemu_def_args},
  'gpc-test.c': {
    'cflags': [cflags, '-DLOGGING_VECTOR_TABLE',
               '-Wno-main', '-Wno-unused-but-set-variable'],
    'qemu_args': ['-M', 'virt,secure=on,virtualization=on,gic-version=3',
                  '-cpu', 'max,x-rme=on',
                  '-semihosting-config', 'enable=on,arg=3',
                  qemu_base_args],
  },
  'rme_gdi.c': {'cflags': cflags, 'qemu_args': qemu_def_args},
  'semiheap.c': {'cflags': cflags, 'qemu_args': qemu_def_args},
  'semiconsole.c': {
    'cflags': cflags,
    'qemu_args': ['-serial', 'none', '-chardev', 'stdio,mux=on,id=stdio0',
                  '-semihosting-config', 'enable=on,chardev=stdio0',
                  '-mon', 'chardev=stdio0,mode=readline',
                  qemu_def_args],
    'wrapper': [prog_run_with_input, 'X']
  },
  '../../multiarch/system/memory.c': {
    'test_name': 'memory-record-replay',
    'qemu_args': qemu_def_args,
    'wrapper': [prog_record_replay],
  },
  'vtimer.c': {
    'cflags': cflags,
    'qemu_args': ['-M', 'virt,virtualization=on,gic-version=2',
                  '-cpu', 'cortex-a57', '-smp', '4',
                  '-semihosting-config', 'enable=on,arg=2',
                  qemu_base_args]
  },
  'wfxt.c': {
    'cflags': cflags,
    'qemu_args': ['-M', 'virt,virtualization=on,gic-version=2',
                  '-cpu', 'max', '-smp', '1',
                  '-semihosting-config', 'enable=on,arg=2',
                  qemu_base_args]
  },
  'ttbr-baddr.c': {
    'cflags': cflags,
    'qemu_args': ['-M', 'virt,virtualization=on', '-cpu', 'max',
                  '-semihosting-config', 'enable=on,arg=2',
                  qemu_base_args]
  },
}

# --- emulated CCA guest ---
# The CCA guest interface is serviced in software.  No virtualization=on: a
# Realm runs at EL1, and the machine now picks the SMC conduit an emulated CCA
# guest needs on its own, which is the arrangement worth testing.
cca_machine = 'virt'
cca_cpu = 'max,x-cca-guest=on'
# Tests that provoke the faults they are testing need a vector table that
# records and returns rather than the default one that stops.  boot.S is built
# as part of each test, so the define reaches it.
cca_log_cflags = [cflags, '-DLOGGING_VECTOR_TABLE_EL1']

tests += {
  'cca.c': {
    'cflags': cflags,
    'qemu_args': ['-M', cca_machine, '-cpu', cca_cpu, qemu_base_args],
  },
  'cca-ripas.c': {
    'cflags': cca_log_cflags,
    'qemu_args': ['-M', cca_machine, '-cpu', cca_cpu + ',x-cca-ripas=1',
                  qemu_base_args],
  },
  # edu's default DMA mask would clamp the alias bit away before the filter
  # saw it, so widen it past the bit x-cca-ipa-bits puts the alias at.
  # highmem-ecam=off keeps ECAM at its low, fixed base so the test can find
  # it without parsing a device tree.
  'cca-dma.c': {
    'cflags': cflags,
    'qemu_args': ['-M', 'virt,highmem-ecam=off',
                  '-cpu', cca_cpu + ',x-cca-ripas=1',
                  '-device', 'edu,dma_mask=0xffffffffffff',
                  qemu_base_args],
  },
  'cca-attest.c': {
    'cflags': cflags,
    'qemu_args': ['-M', cca_machine, '-cpu', cca_cpu, qemu_base_args],
  },
  # On its own this is the control -- the checks pass because nothing moved.
  # The test is the same binary with the VM migrated during its spin; see the
  # file.
  'cca-migrate.c': {
    'cflags': cflags,
    'qemu_args': ['-M', cca_machine, '-cpu', cca_cpu + ',x-cca-ripas=1',
                  qemu_base_args],
  },
  # cca-stage1 provokes a fault too, and keeps the harness's MMU on to do it.
  'cca-stage1.c': {
    'cflags': cca_log_cflags,
    'qemu_args': ['-M', cca_machine, '-cpu', cca_cpu + ',x-cca-ripas=1',
                  qemu_base_args],
  },
}

# The same guests under HVF.  There is no semihosting there, so boot.S reports
# on virt's PL011 instead (PL011_CONSOLE) and the wrapper reads the verdict.
# HVF sizes the VM before -cpu is parsed, so the machine asks for the Realm.
if host_os == 'darwin' and 'CONFIG_HVF' in config_all_accel
  cca_hvf_args = ['-accel', 'hvf', '-display', 'none', '-nodefaults',
                  '-serial', 'stdio']
  cca_hvf_tests = {
    'cca.c': {'cpu': 'host'},
    'cca-attest.c': {'cpu': 'host'},
    'cca-ripas.c': {'cpu': 'host,x-cca-ripas=1', 'log': true},
    'cca-stage1.c': {'cpu': 'host,x-cca-ripas=1', 'log': true},
    'cca-migrate.c': {'cpu': 'host,x-cca-ripas=1'},
    'cca-dma.c': {'cpu': 'host,x-cca-ripas=1', 'machine': ',highmem-ecam=off',
                  'args': ['-device', 'edu,dma_mask=0xffffffffffff']},
  }
  foreach src, t: cca_hvf_tests
    tests += {
      src: {
        'exe_name': fs.stem(src) + '-hvf',
        'cflags': [t.get('log', false) ? cca_log_cflags : cflags,
                   '-DPL011_CONSOLE'],
        'qemu_args': cca_hvf_args + t.get('args', []) +
                     ['-M', 'virt,x-cca-guest=on' + t.get('machine', ''),
                      '-cpu', t['cpu'], '-kernel'],
        'wrapper': [prog_run_and_check_exit_status],
      }
    }
  endforeach
endif
# --- end emulated CCA guest ---

tests += {
  'pauth-3.c': {
    'cc_feat': 'v8.3',
    'cflags': cflags,
    'qemu_args': ['-M', 'virt', '-cpu', 'max,pauth-qarma5=on', qemu_base_args],
  }
}

tests += {
  'mte.S': {
    'cc_feat': 'mte',
    'cflags': cflags,
    'qemu_args': ['-M', 'virt,mte=on', '-cpu', 'max', qemu_base_args],
    'gdb_test': ['--test', files('../gdbstub/test-mte.py'), '--', '--mode=system'],
    'gdb_feat': 'mte-baremetal',
  }
}

if 'qemu-system-aarch64' in emulators
  tcg_tests += {
    'aarch64-softmmu': {
      'cc': 'aarch64-linux-gnu-gcc',
      'cc_alt': ['aarch64-redhat-linux-gcc', 'aarch64-elf-gcc'],
      'cc_dockerfile': 'debian-all-test-cross',
      'cc_feat_cflags': {
        'sve': '-march=armv8.1-a+sve',
        'v8.3': '-march=armv8.3-a',
        'mte':  '-march=armv8.5-a+memtag',
      },
      'folder': 'aarch64/system',
      'gdb_arch': 'aarch64',
      'gdb_feat_version': {
        'mte-baremetal': '16.0',
      },
      'qemu': emulators['qemu-system-aarch64'],
      'tests': tests,
    }
  }
endif
