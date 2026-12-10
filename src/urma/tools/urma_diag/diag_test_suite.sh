#!/bin/bash
# SPDX-License-Identifier: MIT
# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
# Description: urma_diag test suite
#     covers urma_diag_testcase.md 的可自动化用例：功能/码型/注入/参数组合/边界/异常
# Author: qianguoxin
# Create: 2026-12-07
# Note: 用法 ./diag_test_suite.sh <dev_name> <server_ip>
#       --inject 用例需要 -DDIAG_ENABLE_INJECT 编译
#       基本参数默认 --tp_aware --ctp --enable_ipv6（可用环境变量 BASE_ARGS 覆盖），
#       并统一追加 --bind_ip <server_ip>（第二个传参）与 --hugepage_size 2MB

set -u

DIAG="${DIAG:-./urma_diag}"
PASS=0
FAIL=0

usage() {
    echo "用法: $0 <dev_name> <server_ip>"
    exit 1
}

[ $# -ne 2 ] && usage
DEV="$1"
SERVER_IP="$2"

# 基本建链参数（--tp_aware/--ctp/--enable_ipv6，可用环境变量 BASE_ARGS 覆盖），
# 全部用例统一追加：
#   --bind_ip <server_ip>    本地绑定到第二个传参（套件双端同机运行，server 的
#                            listen 地址与 client 的源地址都走指定 IP）
#   --hugepage_size 2MB      大页分配（主机无大页时工具自动回落普通内存并打
#                            ERROR 日志，不影响用例判定）
BASE_ARGS="${BASE_ARGS:---tp_aware --ctp --enable_ipv6} --bind_ip $SERVER_IP --hugepage_size 2MB"

# 上次被中断的残留 urma_diag 仍持有控制端口 21115，会让本次所有 server
# 报 "listen on port failed"，开跑前先清理。
pkill -f "$(basename "$DIAG")" 2>/dev/null
sleep 1

# ---------------------------------------------------------------------------
# 工具函数
# ---------------------------------------------------------------------------

# wait_for_listen <server_log> [timeout_s] [server_pid...]
#   等待 server 打印 listen 横幅后再起 client。不能用 TCP 探测：server 会把探测
#   连接 accept 成一对 client，导致握手失败。
#   横幅写在 server 的 stdout 上，重定向到文件时可能因 stdio 缓冲而延迟落盘；
#   超时后只要给定的 server 进程仍存活就告警并继续（真正的建链失败由后续
#   client 用例暴露），进程已退出才判失败并打印其日志。
wait_for_listen() {
    local log="$1" timeout="${2:-10}"
    shift $(( $# > 2 ? 2 : $# ))
    local i=0 pid alive=0

    while [ "$i" -lt $((timeout * 5)) ]; do
        if grep -q "Waiting for client" "$log" 2>/dev/null; then
            return 0
        fi
        sleep 0.2
        i=$((i + 1))
    done
    for pid in "$@"; do
        kill -0 "$pid" 2>/dev/null && alive=1
    done
    if [ "$alive" -eq 1 ]; then
        echo "[WARN] ${timeout}s 内未看到 listen 横幅（stdout 缓冲或旧版本工具），server 仍存活，继续执行"
        return 0
    fi
    return 1
}

# wait_bounded <pid> <timeout_s>
#   最多等待 timeout 秒；超时则 kill -9 并返回 1（防止用例挂死整个套件）
wait_bounded() {
    local pid="$1" timeout="$2" i=0

    while [ "$i" -lt "$timeout" ]; do
        kill -0 "$pid" 2>/dev/null || return 0
        sleep 1
        i=$((i + 1))
    done
    kill -9 "$pid" 2>/dev/null
    return 1
}

# run_case <name> <expect_ret> <op> <expect_pattern> [args...]
#   双端正常用例：start server + client，校验 client 退出码 + grep 输出；
#   write 模式下 server 退出码应与 client 一致（校验方在 server），read 模式 server 应为 0
run_case() {
    local name="$1" expect_ret="$2" op="$3" pattern="$4"; shift 4
    local s_log="/tmp/diag_s_$$.log" c_log="/tmp/diag_c_$$.log"
    local ret sret

    "$DIAG" --op "$op" -d "$DEV" --eid_idx 0 $BASE_ARGS "$@" > "$s_log" 2>&1 &
    local spid=$!
    if ! wait_for_listen "$s_log" 10 "$spid"; then
        echo "[FAIL] $name (server 未进入 listen / 已退出)"
        sed -n '1,5p' "$s_log" | sed 's/^/        /'
        kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
        FAIL=$((FAIL+1))
        rm -f "$s_log" "$c_log"
        return
    fi
    "$DIAG" --op "$op" -d "$DEV" --eid_idx 0 $BASE_ARGS "$@" -S "$SERVER_IP" > "$c_log" 2>&1
    ret=$?
    wait_bounded "$spid" 60; wait "$spid" 2>/dev/null
    sret=$?

    if [ "$ret" -ne "$expect_ret" ]; then
        echo "[FAIL] $name (exit=$ret expect=$expect_ret)"
        sed -n '1,5p' "$c_log" | sed 's/^/        /'
        FAIL=$((FAIL+1))
    elif { [ "$op" = "write" ] && [ "$sret" -ne "$ret" ]; } || { [ "$op" = "read" ] && [ "$sret" -ne 0 ]; }; then
        echo "[FAIL] $name (server exit=$sret 与 client exit=$ret 不一致)"
        sed -n '1,5p' "$s_log" | sed 's/^/        /'
        FAIL=$((FAIL+1))
    elif [ -n "$pattern" ] && ! grep -q -- "$pattern" "$c_log"; then
        echo "[FAIL] $name (输出缺少 \"$pattern\")"
        sed -n '1,5p' "$c_log" | sed 's/^/        /'
        FAIL=$((FAIL+1))
    else
        echo "[PASS] $name (exit=$ret)"
        PASS=$((PASS+1))
    fi
    rm -f "$s_log" "$c_log"
}

# run_sigint_case <name> <client|server> <op> [args...]
#   长轮次运行中向指定端发送 SIGINT，要求双端在有界时间内以退出码 1 结束
#   （本端发 'Q' 通知对端，双方在下一轮边界退出）。
run_sigint_case() {
    local name="$1" who="$2" op="$3"; shift 3
    local s_log="/tmp/diag_si_s_$$.log" c_log="/tmp/diag_si_c_$$.log"
    local ret sret elapsed start

    "$DIAG" --op "$op" -d "$DEV" --eid_idx 0 $BASE_ARGS "$@" > "$s_log" 2>&1 &
    local spid=$!
    if ! wait_for_listen "$s_log" 10 "$spid"; then
        echo "[FAIL] $name (server 未进入 listen / 已退出)"
        sed -n '1,5p' "$s_log" | sed 's/^/        /'
        kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
        FAIL=$((FAIL+1))
        rm -f "$s_log" "$c_log"
        return
    fi
    "$DIAG" --op "$op" -d "$DEV" --eid_idx 0 $BASE_ARGS "$@" -S "$SERVER_IP" > "$c_log" 2>&1 &
    local cpid=$!
    sleep 3
    if [ "$who" = "client" ]; then
        kill -INT "$cpid"
    else
        kill -INT "$spid"
    fi
    start=$SECONDS
    wait_bounded "$cpid" 40; wait "$cpid" 2>/dev/null; ret=$?
    wait_bounded "$spid" 40; wait "$spid" 2>/dev/null; sret=$?
    elapsed=$((SECONDS - start))

    if [ "$ret" -eq 1 ] && [ "$sret" -eq 1 ] && [ "$elapsed" -le 30 ]; then
        echo "[PASS] $name (exit client=$ret server=$sret, ${elapsed}s)"
        PASS=$((PASS+1))
    else
        echo "[FAIL] $name (exit client=$ret server=$sret, ${elapsed}s; 期望双端 1 且 <=30s)"
        sed -n '1,5p' "$c_log" | sed 's/^/        /'
        sed -n '1,5p' "$s_log" | sed 's/^/        /'
        FAIL=$((FAIL+1))
    fi
    rm -f "$s_log" "$c_log"
}

# run_neg_case <name> <expect_pattern> [cmd...]
#   单端参数/前置错误用例：直接执行命令，期望退出码 1 + 输出含 pattern
run_neg_case() {
    local name="$1" pattern="$2"; shift 2
    local log="/tmp/diag_n_$$.log"
    local ret

    "$DIAG" "$@" > "$log" 2>&1
    ret=$?

    if [ "$ret" -ne 1 ]; then
        echo "[FAIL] $name (exit=$ret expect=1)"
        sed -n '1,5p' "$log" | sed 's/^/        /'
        FAIL=$((FAIL+1))
    elif [ -n "$pattern" ] && ! grep -q -- "$pattern" "$log"; then
        echo "[FAIL] $name (输出缺少 \"$pattern\")"
        sed -n '1,5p' "$log" | sed 's/^/        /'
        FAIL=$((FAIL+1))
    else
        echo "[PASS] $name (exit=$ret)"
        PASS=$((PASS+1))
    fi
    rm -f "$log"
}

# run_client_only <name> [args...]
#   client 单独运行（对端未启动），期望 connect 失败退出 1
run_client_only() {
    local name="$1"; shift
    local log="/tmp/diag_co_$$.log"
    local ret

    "$DIAG" --op write -d "$DEV" --eid_idx 0 $BASE_ARGS "$@" -S "$SERVER_IP" > "$log" 2>&1
    ret=$?

    if [ "$ret" -ne 1 ] || ! grep -q -- "connect" "$log"; then
        echo "[FAIL] $name (exit=$ret)"
        sed -n '1,5p' "$log" | sed 's/^/        /'
        FAIL=$((FAIL+1))
    else
        echo "[PASS] $name (exit=$ret)"
        PASS=$((PASS+1))
    fi
    rm -f "$log"
}

# run_case_asym <name> <expect_ret> <op> <pattern> <server_args...> -- <client_args...>
#   server 与 client 参数不同的用例，"--" 之后为 client 专属参数（"失败轮同步"用例：
#   server 不能带 --rate_limit，否则其 recv 轮询截止时间会被 gap 扩展掩盖超时）
run_case_asym() {
    local name="$1" expect_ret="$2" op="$3" pattern="$4"; shift 4
    local s_args=() c_args=() in_c=0 arg
    for arg in "$@"; do
        if [ "$arg" = "--" ]; then in_c=1; continue; fi
        if [ "$in_c" -eq 0 ]; then s_args+=("$arg"); else c_args+=("$arg"); fi
    done
    local s_log="/tmp/diag_as_$$.log" c_log="/tmp/diag_ac_$$.log"
    local ret sret

    "$DIAG" --op "$op" -d "$DEV" --eid_idx 0 $BASE_ARGS "${s_args[@]}" > "$s_log" 2>&1 &
    local spid=$!
    if ! wait_for_listen "$s_log" 10 "$spid"; then
        echo "[FAIL] $name (server 未进入 listen / 已退出)"
        sed -n '1,5p' "$s_log" | sed 's/^/        /'
        kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
        FAIL=$((FAIL+1))
        rm -f "$s_log" "$c_log"
        return
    fi
    "$DIAG" --op "$op" -d "$DEV" --eid_idx 0 $BASE_ARGS "${c_args[@]}" -S "$SERVER_IP" > "$c_log" 2>&1
    ret=$?
    wait_bounded "$spid" 60; wait "$spid" 2>/dev/null
    sret=$?

    if [ "$ret" -ne "$expect_ret" ]; then
        echo "[FAIL] $name (exit=$ret expect=$expect_ret)"
        sed -n '1,5p' "$c_log" | sed 's/^/        /'
        FAIL=$((FAIL+1))
    elif [ "$sret" -ne "$ret" ]; then
        echo "[FAIL] $name (server exit=$sret 与 client exit=$ret 不一致)"
        sed -n '1,5p' "$s_log" | sed 's/^/        /'
        FAIL=$((FAIL+1))
    elif [ -n "$pattern" ] && ! grep -q -- "$pattern" "$c_log"; then
        echo "[FAIL] $name (输出缺少 \"$pattern\")"
        sed -n '1,5p' "$c_log" | sed 's/^/        /'
        FAIL=$((FAIL+1))
    else
        echo "[PASS] $name (exit=$ret)"
        PASS=$((PASS+1))
    fi
    rm -f "$s_log" "$c_log"
}

# run_missing_dev_case
#   设备不存在：server 用真实设备正常 listen，client 用不存在设备（connect 成功后
#   在 init_device 阶段报 get device），避免双端都 nonexist 时的启动竞态。
run_missing_dev_case() {
    local log="/tmp/diag_dm_$$.log" ret

    "$DIAG" --op write -d "$DEV" --eid_idx 0 $BASE_ARGS -l 4 -J 1 -s 16M -n 2 --pattern_index 1 \
        > /tmp/diag_dms_$$.log 2>&1 &
    local spid=$!
    if ! wait_for_listen /tmp/diag_dms_$$.log 10 "$spid"; then
        echo "[FAIL] 异常 设备不存在 (server 未进入 listen)"
        kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
        FAIL=$((FAIL+1))
        rm -f /tmp/diag_dms_$$.log
        return
    fi

    "$DIAG" --op write -d nonexist_dev --eid_idx 0 $BASE_ARGS -l 4 -J 1 -s 16M -n 2 \
        --pattern_index 1 -S "$SERVER_IP" > "$log" 2>&1
    ret=$?
    # the client connects and handshakes, then dies in res_create (init_device);
    # the server fails at exchange_info once the client is gone. bound the wait
    # anyway so no leftover server holds the port
    wait_bounded "$spid" 10

    if [ "$ret" -ne 1 ] || ! grep -q -- "get device" "$log"; then
        echo "[FAIL] 异常 设备不存在 (exit=$ret)"
        sed -n '1,5p' "$log" | sed 's/^/        /'
        FAIL=$((FAIL+1))
    else
        echo "[PASS] 异常 设备不存在 (exit=$ret)"
        PASS=$((PASS+1))
    fi
    rm -f "$log" /tmp/diag_dms_$$.log
}

# run_multi_case <name> <npair> [args...]
#   多打一：1 个 server(--pair_num npair) + npair 个 client(各 --pair_num 1)
run_multi_case() {
    local name="$1" npair="$2"; shift 2
    local s_log="/tmp/diag_ms_$$.log"
    local cpid cpids="" ret=0

    "$DIAG" --op write -d "$DEV" --eid_idx 0 $BASE_ARGS --seg_pre_jetty --pair_num "$npair" "$@" > "$s_log" 2>&1 &
    local spid=$!
    if ! wait_for_listen "$s_log" 10 "$spid"; then
        echo "[FAIL] $name (server 未进入 listen / 已退出)"
        kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
        FAIL=$((FAIL+1))
        rm -f "$s_log"
        return
    fi

    for i in $(seq 0 $((npair-1))); do
        "$DIAG" --op write -d "$DEV" --eid_idx "$i" $BASE_ARGS --seg_pre_jetty "$@" \
            -S "$SERVER_IP" > "/tmp/diag_mc_${i}_$$.log" 2>&1 &
        cpids="$cpids $!"
    done

    for cpid in $cpids; do wait "$cpid" || ret=1; done
    wait "$spid" || ret=1

    if [ "$ret" -eq 0 ]; then
        echo "[PASS] $name"
        PASS=$((PASS+1))
    else
        echo "[FAIL] $name"
        FAIL=$((FAIL+1))
    fi
    rm -f "$s_log" /tmp/diag_mc_*_$$.log
}

# run_one_to_many_case <name> <npair> [args...]
#   1 打多：npair 个 server(各 --pair_num 1, 端口 21115+i) + 1 个 client(--pair_num npair)
run_one_to_many_case() {
    local name="$1" npair="$2"; shift 2
    local spids="" ret=0

    for i in $(seq 0 $((npair-1))); do
        "$DIAG" --op write -d "$DEV" --eid_idx "$i" $BASE_ARGS -P $((21115+i)) --seg_pre_jetty --pair_num 1 \
            "$@" > "/tmp/diag_os_${i}_$$.log" 2>&1 &
        spids="$spids $!"
    done
    for i in $(seq 0 $((npair-1))); do
        if ! wait_for_listen "/tmp/diag_os_${i}_$$.log" 10 $spids; then
            echo "[FAIL] $name (server $i 未进入 listen)"
            for spid in $spids; do kill "$spid" 2>/dev/null; done
            for spid in $spids; do wait "$spid" 2>/dev/null; done
            FAIL=$((FAIL+1))
            rm -f /tmp/diag_os_*_$$.log
            return
        fi
    done

    "$DIAG" --op write -d "$DEV" --eid_idx 0 $BASE_ARGS --seg_pre_jetty --pair_num "$npair" \
        "$@" -S "$SERVER_IP" > /tmp/diag_oc_$$.log 2>&1
    ret=$?

    for spid in $spids; do wait "$spid" || ret=1; done

    if [ "$ret" -eq 0 ]; then
        echo "[PASS] $name"
        PASS=$((PASS+1))
    else
        echo "[FAIL] $name"
        FAIL=$((FAIL+1))
    fi
    rm -f /tmp/diag_os_*_$$.log /tmp/diag_oc_$$.log
}

# run_many_to_many_case <name> <npair> [args...]
#   9 打 9：npair 个 server + npair 个 client，各 --pair_num npair
run_many_to_many_case() {
    local name="$1" npair="$2"; shift 2
    local spids="" cpids="" ret=0

    for i in $(seq 0 $((npair-1))); do
        "$DIAG" --op write -d "$DEV" --eid_idx "$i" $BASE_ARGS -P $((21115+i)) --seg_pre_jetty --pair_num "$npair" \
            "$@" > "/tmp/diag_9s_${i}_$$.log" 2>&1 &
        spids="$spids $!"
    done
    for i in $(seq 0 $((npair-1))); do
        if ! wait_for_listen "/tmp/diag_9s_${i}_$$.log" 10 $spids; then
            echo "[FAIL] $name (server $i 未进入 listen)"
            for spid in $spids; do kill "$spid" 2>/dev/null; done
            for spid in $spids; do wait "$spid" 2>/dev/null; done
            FAIL=$((FAIL+1))
            rm -f /tmp/diag_9s_*_$$.log
            return
        fi
    done

    for i in $(seq 0 $((npair-1))); do
        "$DIAG" --op write -d "$DEV" --eid_idx "$i" $BASE_ARGS --seg_pre_jetty --pair_num "$npair" \
            "$@" -S "$SERVER_IP" > "/tmp/diag_9c_${i}_$$.log" 2>&1 &
        cpids="$cpids $!"
    done

    for cpid in $cpids; do wait "$cpid" || ret=1; done
    for spid in $spids; do wait "$spid" || ret=1; done

    if [ "$ret" -eq 0 ]; then
        echo "[PASS] $name"
        PASS=$((PASS+1))
    else
        echo "[FAIL] $name"
        FAIL=$((FAIL+1))
    fi
    rm -f /tmp/diag_9s_*_$$.log /tmp/diag_9c_*_$$.log
}

echo "===== urma_diag 测试套件: dev=$DEV server=$SERVER_IP ====="
# ---------------------------------------------------------------------------
# 一、功能测试（典型场景 + 码型 + 输出）
# ---------------------------------------------------------------------------

# 场景1: 大包单 jetty
run_case "场景1 write"  0 write "success!" -l 4 -J 1 -s 256M -n 4 --pattern_index 1
run_case "场景1 read"   0 read  "success!" -l 4 -J 1 -s 256M -n 4 --pattern_index 1

# 场景2: 单进程多 jetty（必须 --seg_pre_jetty）
run_case "场景2 write"  0 write "success!" -l 4 -J 9 -s 16M -n 10 --seg_pre_jetty --pattern_index 1
run_case "场景2 read"   0 read  "success!" -l 4 -J 9 -s 16M -n 10 --seg_pre_jetty --pattern_index 2

# 场景3: 多进程三种拓扑
run_multi_case     "场景3 多打一(3→1)" 3 -l 4 -s 16M -n 4 --pattern_index 1
run_one_to_many_case  "场景3 1打多(1→3)" 3 -l 4 -s 16M -n 4 --pattern_index 1
run_many_to_many_case "场景3 9打9(3×3)" 3 -l 4 -s 16M -n 4 --pattern_index 1

# 码型校验
run_case "码型1 三角波"    0 write "success!" -l 4 -J 1 -s 16M -n 4 --pattern_index 1
run_case "码型2 滑动窗口"  0 write "success!" -l 4 -J 1 -s 16M -n 4 --pattern_index 2
run_case "码型3 PRBS31"    0 write "success!" -l 4 -J 1 -s 16M -n 4 --pattern_index 3 --pattern_seed 12345
run_case "码型4 自定义str" 0 write "success!" -l 4 -J 1 -s 16M -n 4 --pattern_index 4 --pattern_str AB
run_case "码型3 跨4KiB"    0 write "success!" -l 4 -J 1 -s 64M -n 4 --pattern_index 3 --pattern_seed 7

# ---------------------------------------------------------------------------
# 二、故障注入（需 -DDIAG_ENABLE_INJECT 编译）--inject <轮次>:<绝对bit位置>
# ---------------------------------------------------------------------------

run_case "注入 单bit(0:3)"        2 write "0:3" -l 4 -J 1 -s 16M -n 2 --pattern_index 1 --inject 0:3
run_case "注入 多位置(0:3,0:100)" 2 write "0:3" -l 4 -J 1 -s 16M -n 2 --pattern_index 1 --inject 0:3 --inject 0:100
run_case "注入 指定轮次(1:3)"     2 write "1:3" -l 4 -J 1 -s 16M -n 3 --pattern_index 1 --inject 1:3
run_case "注入 跨jetty(jetty1 bit0)" 2 write "268435456" -l 2 -J 2 -s 16M -n 2 --seg_pre_jetty --pattern_index 1 --inject 0:268435456

# ---------------------------------------------------------------------------
# 三、参数组合
# ---------------------------------------------------------------------------

run_case "sge_num=4"      0 write "success!" -l 4 -J 1 -s 16M -n 4 --sge_num 4 --pattern_index 1
run_case "trans_mode=RM"  0 write "success!" -l 4 -J 1 -s 16M -n 4 -p 0 --pattern_index 1
run_case "trans_mode=RC"  0 write "success!" -l 4 -J 1 -s 16M -n 4 -p 1 --pattern_index 1
run_case "warm_up"        0 write "success!" -l 4 -J 1 -s 16M -n 4 -w --pattern_index 1
run_case "bw_unit=GiB"    0 write "success!" -l 4 -J 1 -s 16M -n 4 --bw_unit GiB --pattern_index 1
run_case "jfc_inline"     0 write "success!" -l 4 -J 1 -s 16M -n 4 -c --pattern_index 1
run_case "lock_free"      0 write "success!" -l 4 -J 1 -s 16M -n 4 -L --pattern_index 1
run_case "rate_limit"     0 write "success!" -l 4 -J 1 -s 16M -n 4 --rate_limit 10 --pattern_index 1

# ---------------------------------------------------------------------------
# 四、边界
# ---------------------------------------------------------------------------

run_case "边界 最大1GiB"  0 write "success!" -l 4 -J 1 -s 256M -n 2 --pattern_index 1
run_neg_case "边界 非4K整数倍" "page_size" --op write -d "$DEV" --eid_idx 0 $BASE_ARGS -l 1 -J 1 -s 5000 -n 2 --pattern_index 1
run_neg_case "边界 l超jfs_depth" "jfs_depth" --op write -d "$DEV" --eid_idx 0 $BASE_ARGS -l 200 -J 1 -s 16M -n 2 --pattern_index 1
run_neg_case "边界 iters=0" "iters" --op write -d "$DEV" --eid_idx 0 -n 0

# ---------------------------------------------------------------------------
# 五、异常
# ---------------------------------------------------------------------------

run_neg_case "异常 缺-d" "" --op write
run_neg_case "异常 非法op" "invalid" --op send -d "$DEV"
run_neg_case "异常 非法pattern" "pattern_index" --op write -d "$DEV" --eid_idx 0 --pattern_index 5
run_neg_case "异常 pattern4缺str" "pattern_str" --op write -d "$DEV" --eid_idx 0 --pattern_index 4
run_neg_case "异常 非法hugepage_size" "hugepage_size" --op write -d "$DEV" --eid_idx 0 --hugepage_size 3MB
run_missing_dev_case
run_client_only "异常 对端未启动" -l 4 -J 1 -s 16M -n 2 --pattern_index 1

# 以下异常路径必须在有界时间内结束。
# 失败轮同步：单轮 poll 超时后两端仍做结果交换，不再错位 300s。
#   client 限速 0.5Gbps，每轮提交前自旋 ~17s；server 不限速，recv poll 10s 超时
#   -> 该轮 status=2 同步给 client 打印 "failed (recv poll timeout)"，整体有界结束、退出码 2。
#   注意 server 不能带 --rate_limit：轮询截止时间会按 gap x jettys 扩展（正确的
#   生产行为），那样 10s 超时永远不会触发，用例就失去了意义。
run_case_asym "异常 失败轮同步" 2 write "failed (recv poll timeout)" \
    -l 4 -J 1 -s 256M -n 2 --pattern_index 1 -- \
    -l 4 -J 1 -s 256M -n 2 --rate_limit 0.5 --pattern_index 1

# client Ctrl-C -> 发 'Q'，server 下一轮边界退出，不再空转 iters x 10s
run_sigint_case "异常 Ctrl-C(client) 有界退出" client write \
    -l 4 -J 1 -s 16M -n 1000 --pattern_index 1

# read 模式 server 阻塞在 "end" 无限等待，Ctrl-C 必须能打断
run_sigint_case "异常 Ctrl-C(read server) 可中断" server read \
    -l 4 -J 1 -s 16M -n 1000 --pattern_index 1

# server Ctrl-C -> 结果交换携带 STOPPED，client 同步退出
run_sigint_case "异常 Ctrl-C(server) 有界退出" server write \
    -l 4 -J 1 -s 16M -n 1000 --pattern_index 1

echo ""
echo "===== 结果: $PASS passed, $FAIL failed ====="
[ "$FAIL" -eq 0 ] || exit 1
