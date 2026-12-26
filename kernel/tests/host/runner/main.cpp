/*
 * Copyright (c) 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <stdio.h>
#include <stdarg.h>

#include <string>

#include <gtest/gtest.h>
#include <host/bridge.h>

void report(const char *file, int line, const char *msg)
{
    GTEST_MESSAGE_AT_(file, line, msg, ::testing::TestPartResult::kNonFatalFailure);
}

extern "C" void host_test_fail(const char *file, int line, const char *fmt, ...)
{
    char buf[2048];
    va_list va;
    va_start(va, fmt);
    vsnprintf(buf, sizeof(buf), fmt, va);
    va_end(va);
    report(file, line, buf);
}

class kernel_test : public testing::Test
{
    unsigned int index_;

public:
    explicit kernel_test(unsigned int index) : index_{index}
    {
    }

    void TestBody() override
    {
        host_run_test(index_);
    }
};

int main(int argc, char **argv)
{
    /* Don't lose the kernel log if a test panics */
    setvbuf(stdout, nullptr, _IOLBF, 0);
    testing::InitGoogleTest(&argc, argv);

    for (unsigned int i = 0; i < host_nr_tests(); i++)
    {
        /* Kernel test names are "suite.name" */
        const std::string full = host_test_name(i);
        const auto dot = full.find('.');

        testing::RegisterTest(full.substr(0, dot).c_str(), full.substr(dot + 1).c_str(), nullptr,
                              nullptr, __FILE__, __LINE__,
                              [i]() -> testing::Test * { return new kernel_test(i); });
    }

    return RUN_ALL_TESTS();
}
