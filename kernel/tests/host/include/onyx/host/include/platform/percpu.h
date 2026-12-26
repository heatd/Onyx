/*
 * Copyright (c) 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#ifndef _ONYX_X86_PERCPU_H
#define _ONYX_X86_PERCPU_H

/* Host unittest build: there is exactly one simulated CPU, and percpu variables are plain globals
 * (no %gs-relative accesses). __cpu_base is 0, so get_per_cpu_ptr(var) == &var. */

#define __host_pcpu(var) (*(volatile __typeof__(var) *) &(var))

#define get_per_cpu(var)         __host_pcpu(var)
#define get_per_cpu_stable(var)  (var)
#define get_per_cpu_no_cast(var) ((unsigned long) __host_pcpu(var))

#define get_per_cpu_1(var) __host_pcpu(var)
#define get_per_cpu_2(var) __host_pcpu(var)
#define get_per_cpu_4(var) __host_pcpu(var)
#define get_per_cpu_8(var) __host_pcpu(var)

#define write_per_cpu_1(var, val) (__host_pcpu(var) = (__typeof__(var)) (val))
#define write_per_cpu_2(var, val) write_per_cpu_1(var, val)
#define write_per_cpu_4(var, val) write_per_cpu_1(var, val)
#define write_per_cpu_8(var, val) write_per_cpu_1(var, val)

#define add_per_cpu_1(var, val) (__host_pcpu(var) += (val))
#define add_per_cpu_2(var, val) add_per_cpu_1(var, val)
#define add_per_cpu_4(var, val) add_per_cpu_1(var, val)
#define add_per_cpu_8(var, val) add_per_cpu_1(var, val)

#define inc_per_cpu_1(var) (__host_pcpu(var)++)
#define inc_per_cpu_2(var) inc_per_cpu_1(var)
#define inc_per_cpu_4(var) inc_per_cpu_1(var)
#define inc_per_cpu_8(var) inc_per_cpu_1(var)

#define dec_per_cpu_1(var) (__host_pcpu(var)--)
#define dec_per_cpu_2(var) dec_per_cpu_1(var)
#define dec_per_cpu_4(var) dec_per_cpu_1(var)
#define dec_per_cpu_8(var) dec_per_cpu_1(var)

#define dec_and_test_pcpu_1(var) (--__host_pcpu(var) == 0)
#define dec_and_test_pcpu_2(var) dec_and_test_pcpu_1(var)
#define dec_and_test_pcpu_4(var) dec_and_test_pcpu_1(var)
#define dec_and_test_pcpu_8(var) dec_and_test_pcpu_1(var)

#define add_and_return_per_cpu_1(var, val) (__host_pcpu(var) += (val))
#define add_and_return_per_cpu_2(var, val) add_and_return_per_cpu_1(var, val)
#define add_and_return_per_cpu_4(var, val) add_and_return_per_cpu_1(var, val)
#define add_and_return_per_cpu_8(var, val) add_and_return_per_cpu_1(var, val)

#endif
