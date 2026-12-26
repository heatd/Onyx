/*
 * Copyright (c) 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef _HOST_BRIDGE_H
#define _HOST_BRIDGE_H

#ifdef __cplusplus
extern "C" {
#endif

void host_test_fail(const char *file, int line, const char *fmt, ...);

/* Tests registered by the kernel side, using <host/test.h>'s TEST() */
unsigned int host_nr_tests(void);
const char *host_test_name(unsigned int index);
void host_run_test(unsigned int index);

#ifdef __cplusplus
}
#endif

#endif
