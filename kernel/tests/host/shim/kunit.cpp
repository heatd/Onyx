/*
 * Copyright (c) 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include <onyx/panic.h>
#include <onyx/vector.h>

#include <host/test.h>

static constinit cul::vector<onx::test *> tests;

void test_register(onx::test *t)
{
    if (!tests.push_back(t))
        panic("Failed to register test %s\n", t->name_);
}

extern "C" unsigned int host_nr_tests(void)
{
    return tests.size();
}

extern "C" const char *host_test_name(unsigned int index)
{
    return tests[index]->name_;
}

extern "C" void host_run_test(unsigned int index)
{
    auto t = tests[index];

    /* Tests may run more than once (--gtest_repeat) */
    t->__success_ = true;
    t->do_test();

    /* Tests that use <onyx/kunit.h> directly only report failures through __success_ */
    if (!t->__success_)
        host_test_fail(__FILE__, __LINE__, "%s failed", t->name_);
}
