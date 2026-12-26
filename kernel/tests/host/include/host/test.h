/*
 * Copyright (c) 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef _HOST_TEST_H
#define _HOST_TEST_H

/* Kernel-side test definitions. Same TEST(), EXPECT_* and ASSERT_* as in-kernel kunit, but failures
 * are reported to the gtest runner. <gtest/gtest.h> can't be mixed with kernel headers. */

#include <onyx/kunit.h>

#include <host/bridge.h>

#undef UNITTEST_FAIL_TRACEF
#define UNITTEST_FAIL_TRACEF(str, x...) host_test_fail(__FILE__, __LINE__, str, ##x)

#endif
