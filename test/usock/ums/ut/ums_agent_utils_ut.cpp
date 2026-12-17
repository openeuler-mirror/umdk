/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
 *
 * White-box unit tests for the UMS agent helper layer (ums_agent_utils.c).
 *
 * Coverage: address parsing (IPv4 / IPv6 / IPv4-mapped IPv6), normalization of
 * v4-mapped addresses, equality with family mismatch and NULL operands, sockaddr
 * conversion for both families plus the unsupported-family rejection, textual
 * formatting, and timespec subtraction including the nanosecond borrow.
 * ums_agent_get_monotonic_time is smoke-tested only: its error branch needs
 * clock_gettime() to fail, which cannot be forced without a clock stub.
 *
 * The production TU is #included so its static symbols stay reachable, and
 * ums_agent_log_output is stubbed out. No real socket is created.
 */

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#include "ums_agent_utils.c" /* NOLINT: white-box include of production TU */

void ums_agent_log_output(enum ums_agent_log_level level, const char *func,
    int line, const char *fmt, ...)
{
    (void)level;
    (void)func;
    (void)line;
    (void)fmt;
}

namespace {

struct in_addr In4(const char *text)
{
    struct in_addr addr = {};
    EXPECT_EQ(inet_pton(AF_INET, text, &addr), 1);
    return addr;
}

struct in6_addr In6(const char *text)
{
    struct in6_addr addr = {};
    EXPECT_EQ(inet_pton(AF_INET6, text, &addr), 1);
    return addr;
}

struct ums_agent_ip_addr Addr4(const char *text)
{
    struct ums_agent_ip_addr addr = {};
    addr.family = AF_INET;
    addr.ip.in4 = In4(text);
    return addr;
}

struct ums_agent_ip_addr Addr6(const char *text)
{
    struct ums_agent_ip_addr addr = {};
    addr.family = AF_INET6;
    addr.ip.in6 = In6(text);
    return addr;
}

} // namespace

TEST(UtilsIpAddrFromStr, ParsesSupportedForms)
{
    struct ums_agent_ip_addr addr = {};
    struct in_addr want4 = In4("192.0.2.10");
    struct in6_addr want6 = In6("2001:db8::1");

    ASSERT_EQ(ums_agent_ip_addr_from_str(&addr, "192.0.2.10"), 0);
    EXPECT_EQ(addr.family, AF_INET);
    EXPECT_EQ(memcmp(&addr.ip.in4, &want4, sizeof(want4)), 0);

    ASSERT_EQ(ums_agent_ip_addr_from_str(&addr, "2001:db8::1"), 0);
    EXPECT_EQ(addr.family, AF_INET6);
    EXPECT_EQ(memcmp(&addr.ip.in6, &want6, sizeof(want6)), 0);

    /* A v4-mapped literal must collapse to AF_INET, otherwise the same peer
     * compares unequal depending on which spelling the peer used. */
    ASSERT_EQ(ums_agent_ip_addr_from_str(&addr, "::ffff:192.0.2.10"), 0);
    EXPECT_EQ(addr.family, AF_INET);
    EXPECT_EQ(memcmp(&addr.ip.in4, &want4, sizeof(want4)), 0);
}

TEST(UtilsIpAddrFromStr, RejectsMalformedTextAndNulls)
{
    struct ums_agent_ip_addr addr = {};

    EXPECT_EQ(ums_agent_ip_addr_from_str(&addr, "192.0.2.300"), -1);
    EXPECT_EQ(ums_agent_ip_addr_from_str(&addr, "192.0.2"), -1);
    EXPECT_EQ(ums_agent_ip_addr_from_str(&addr, "localhost"), -1);
    EXPECT_EQ(ums_agent_ip_addr_from_str(&addr, ""), -1);
    EXPECT_EQ(ums_agent_ip_addr_from_str(nullptr, "192.0.2.10"), -1);
    EXPECT_EQ(ums_agent_ip_addr_from_str(&addr, nullptr), -1);
}

TEST(UtilsIpAddrNormalize, CollapsesV4MappedIpv6Only)
{
    /* "::ffff:c000:20a" is the hex spelling of ::ffff:192.0.2.10. */
    struct ums_agent_ip_addr mapped = Addr6("::ffff:c000:20a");
    ums_agent_ip_addr_normalize(&mapped);
    EXPECT_EQ(mapped.family, AF_INET);
    struct in_addr want = In4("192.0.2.10");
    EXPECT_EQ(memcmp(&mapped.ip.in4, &want, sizeof(want)), 0);

    struct ums_agent_ip_addr native = Addr6("2001:db8::1");
    struct in6_addr want6 = native.ip.in6;
    ums_agent_ip_addr_normalize(&native);
    EXPECT_EQ(native.family, AF_INET6);
    EXPECT_EQ(memcmp(&native.ip.in6, &want6, sizeof(want6)), 0);

    struct ums_agent_ip_addr unknown = {};
    unknown.family = AF_UNIX;
    ums_agent_ip_addr_normalize(&unknown);
    EXPECT_EQ(unknown.family, AF_UNIX);

    ums_agent_ip_addr_normalize(nullptr); /* must not crash */
}

TEST(UtilsIpAddrEqual, ComparesSameFamilyValues)
{
    struct ums_agent_ip_addr a4 = Addr4("192.0.2.10");
    struct ums_agent_ip_addr b4 = Addr4("192.0.2.10");
    struct ums_agent_ip_addr c4 = Addr4("192.0.2.11");
    EXPECT_TRUE(ums_agent_ip_addr_equal(&a4, &b4));
    EXPECT_FALSE(ums_agent_ip_addr_equal(&a4, &c4));

    struct ums_agent_ip_addr a6 = Addr6("2001:db8::1");
    struct ums_agent_ip_addr b6 = Addr6("2001:db8::1");
    struct ums_agent_ip_addr c6 = Addr6("2001:db8::2");
    EXPECT_TRUE(ums_agent_ip_addr_equal(&a6, &b6));
    EXPECT_FALSE(ums_agent_ip_addr_equal(&a6, &c6));
}

TEST(UtilsIpAddrEqual, RejectsFamilyMismatchAndNulls)
{
    struct ums_agent_ip_addr v4 = Addr4("0.0.0.1");
    struct ums_agent_ip_addr v6 = Addr6("::1");
    EXPECT_FALSE(ums_agent_ip_addr_equal(&v4, &v6));

    v6.family = AF_UNIX;
    EXPECT_FALSE(ums_agent_ip_addr_equal(&v4, &v6));

    EXPECT_TRUE(ums_agent_ip_addr_equal(nullptr, nullptr));
    EXPECT_FALSE(ums_agent_ip_addr_equal(&v4, nullptr));
    EXPECT_FALSE(ums_agent_ip_addr_equal(nullptr, &v4));
}

TEST(UtilsIpAddrToSockaddr, ConvertsIpv4)
{
    struct ums_agent_ip_addr addr = Addr4("192.0.2.10");
    struct sockaddr_storage storage = {};
    socklen_t len = 0;
    struct in_addr want = In4("192.0.2.10");

    ASSERT_EQ(ums_agent_ip_addr_to_sockaddr(&addr, 61080,
        reinterpret_cast<struct sockaddr *>(&storage), &len), 0);
    EXPECT_EQ(len, static_cast<socklen_t>(sizeof(struct sockaddr_in)));

    const struct sockaddr_in *sin = reinterpret_cast<const struct sockaddr_in *>(&storage);
    EXPECT_EQ(sin->sin_family, AF_INET);
    EXPECT_EQ(sin->sin_port, htons(61080));
    EXPECT_EQ(memcmp(&sin->sin_addr, &want, sizeof(want)), 0);
}

TEST(UtilsIpAddrToSockaddr, ConvertsIpv6)
{
    struct ums_agent_ip_addr addr = Addr6("2001:db8::1");
    struct sockaddr_storage storage = {};
    socklen_t len = 0;
    struct in6_addr want = In6("2001:db8::1");

    ASSERT_EQ(ums_agent_ip_addr_to_sockaddr(&addr, 61080,
        reinterpret_cast<struct sockaddr *>(&storage), &len), 0);
    EXPECT_EQ(len, static_cast<socklen_t>(sizeof(struct sockaddr_in6)));

    const struct sockaddr_in6 *sin6 = reinterpret_cast<const struct sockaddr_in6 *>(&storage);
    EXPECT_EQ(sin6->sin6_family, AF_INET6);
    EXPECT_EQ(sin6->sin6_port, htons(61080));
    EXPECT_EQ(memcmp(&sin6->sin6_addr, &want, sizeof(want)), 0);
}

TEST(UtilsIpAddrToSockaddr, RejectsUnsupportedFamilyAndNulls)
{
    struct sockaddr_storage storage = {};
    socklen_t len = 0;
    struct sockaddr *sa = reinterpret_cast<struct sockaddr *>(&storage);
    struct ums_agent_ip_addr addr = Addr4("192.0.2.10");

    addr.family = AF_UNIX;
    EXPECT_EQ(ums_agent_ip_addr_to_sockaddr(&addr, 1, sa, &len), -1);

    struct ums_agent_ip_addr good = Addr4("192.0.2.10");
    EXPECT_EQ(ums_agent_ip_addr_to_sockaddr(nullptr, 1, sa, &len), -1);
    EXPECT_EQ(ums_agent_ip_addr_to_sockaddr(&good, 1, nullptr, &len), -1);
    EXPECT_EQ(ums_agent_ip_addr_to_sockaddr(&good, 1, sa, nullptr), -1);
}

TEST(UtilsIpAddrFmt, FormatsBothFamilies)
{
    struct ums_agent_ip_addr v4 = Addr4("192.0.2.10");
    EXPECT_STREQ(ums_agent_ip_addr_fmt(&v4).str, "192.0.2.10");

    struct ums_agent_ip_addr v6 = Addr6("2001:db8::1");
    EXPECT_STREQ(ums_agent_ip_addr_fmt(&v6).str, "2001:db8::1");
}

/* end lands in the next second but before start's nanosecond mark, so the raw
 * delta of 1 must borrow down to 0. Without the borrow fix an "elapsed >=
 * timeout" check would fire a full second early. */
TEST(UtilsTimespecDiffSec, HandlesWholeAndBorrowingDeltas)
{
    struct timespec start = {10, 0};
    struct timespec end = {13, 0};
    EXPECT_EQ(ums_agent_timespec_diff_sec(&start, &end), 3);
    EXPECT_EQ(ums_agent_timespec_diff_sec(&start, &start), 0);

    start.tv_sec = 1;
    start.tv_nsec = 900000000L;
    end.tv_sec = 2;
    end.tv_nsec = 100000000L;
    EXPECT_EQ(ums_agent_timespec_diff_sec(&start, &end), 0);

    start.tv_sec = 5;
    start.tv_nsec = 999999999L;
    end.tv_sec = 6;
    end.tv_nsec = 0;
    EXPECT_EQ(ums_agent_timespec_diff_sec(&start, &end), 0);

    start.tv_sec = 20;
    start.tv_nsec = 0;
    end.tv_sec = 18;
    end.tv_nsec = 0;
    EXPECT_EQ(ums_agent_timespec_diff_sec(&start, &end), -2);
}

TEST(UtilsMonotonicTime, ReturnsUsableTimestamp)
{
    struct timespec ts = {};

    ums_agent_get_monotonic_time(&ts);
    EXPECT_GT(ts.tv_sec, 0);
    EXPECT_GE(ts.tv_nsec, 0);
    EXPECT_LT(ts.tv_nsec, 1000000000L);
}
