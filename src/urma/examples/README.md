# SPDX-License-Identifier: MIT

# Copyright (c) Huawei Technologies Co., Ltd. 2021-2025. All rights reserved.

# URMA Sample

`urma_sample` is a client/server example of the URMA API. It demonstrates device query, context creation,
JFC/JFR/Jetty creation, memory registration, segment and jetty exchange over a TCP socket, import, and
send/write/read operations.

## 1. Build and Install

```bash
cd src
mkdir build
cd build
cmake .. -D BUILD_ALL=disable -D BUILD_URMA=enable
make install -j
```

After `make install`, the program is installed in `/usr/bin/urma_sample`, and this document is installed in
`/usr/share/doc/umdk-examples/urma_example/README.md`. If you only run `make`, the program can be found in
`UMDK/src/build/urma/examples/urma_sample`.

## 2. Check the Local Device

Make sure the URMA environment has been configured correctly. Check the local device by running:

```bash
urma_admin show
```

## 3. Run the Sample

- Run the **server command** on the first server and the **client command** on the second server.
- The IP address of the first server is `192.168.100.100` in the following examples.
- The server keeps running until you press Enter and accepts at most 10 clients.
- The client connects to the server, performs write, read, and send operations once, prints the results, and exits.

### 3.1 Usage

```text
Usage:
  -m, --trans-mode <mode>    urma mode: 0 for RM, 1 for RC, 2 for UM, 3 for RS (default 0)
  -d, --dev-name <dev>       device name, e.g. udma for UB
  -i, --server-ip <ip>       server ip address given only by client
  -p, --server-port <port>   listen on/connect to port <port> (default 18515)
  -t, --tp-type <type>       0 for URMA_RTP, 1 for URMA_CTP, 2 for URMA_UTP (default 0)
  -u, --multi-path           use multipath instead of single path (default false)
  -e, --event-mode           demo jfc event (default false)
  -c, --cs-coexist           client and server coexist in a process (default false)
```

Notes:

- `-i` determines the role. With `-i`, the program runs as a client. Without `-i`, it runs as a server.
- `--multi-path` is declared as an option that takes an argument, so use `--multi-path 1` for the long form.
  The value is ignored. The short form `-u` takes no argument.
- `-c` does not work in the current code: option parsing fails and the usage is printed. The cases in this
  document do not use it.
- Values greater than 3 for `-m` and greater than 2 for `-t` are rejected.

### 3.2 Parameter Combination Rules

The program checks the parameters based on whether the device name starts with `bonding`.

**Bonding device**

| Condition                                      | Result                                                            |
| ---------------------------------------------- | ----------------------------------------------------------------- |
| `-m 0` with `-u`, or `-m 1`                    | Accepted                                                          |
| `-m 0` without `-u`, or `-m 2`, or `-m 3`      | Error and exit                                                    |
| `-t` is specified                              | Warning only. The tp type should not be set for a bonding device  |
| `-e` is specified with `-i 127.0.0.1` and `-u` | Error and exit. In loopback, only RC with single path is accepted |

**Non-bonding device (for example, udma)**

| Condition                                       | Result                                                 |
| ----------------------------------------------- | ------------------------------------------------------ |
| `-m 0`, `-m 1`, or `-m 3` with `-t 0` or `-t 1` | Accepted                                               |
| `-m 2` with `-t 2`                              | Accepted                                               |
| `-u` is specified                               | Error and exit. Multi path is only for bonding devices |
| `-m 2` with `-t 0` or `-t 1`                    | Error and exit                                         |
| `-m 0`, `-m 1`, or `-m 3` with `-t 2`           | Error and exit                                         |

### 3.3 Supported Use Cases

| Device  | trans\_mode (m) | multi\_path (u)        | tp\_type (t)             | Server command                           | Client command                                              |
| ------- | --------------- | ---------------------- | ------------------------ | ---------------------------------------- | ----------------------------------------------------------- |
| bonding | RM (0)          | Required               | Not set (warning if set) | `./urma_sample -m 0 -u -d bonding_dev_0` | `./urma_sample -m 0 -u -d bonding_dev_0 -i 192.168.100.100` |
| bonding | RC (1)          | TRUE                   | Not set (warning if set) | `./urma_sample -m 1 -u -d bonding_dev_0` | `./urma_sample -m 1 -u -d bonding_dev_0 -i 192.168.100.100` |
| bonding | RC (1)          | FALSE                  | Not set (warning if set) | `./urma_sample -m 1 -d bonding_dev_0`    | `./urma_sample -m 1 -d bonding_dev_0 -i 192.168.100.100`    |
| udma    | RM (0)          | Not set (error if set) | URMA\_RTP (0)            | `./urma_sample -m 0 -t 0 -d udma2`       | `./urma_sample -m 0 -t 0 -d udma2 -i 192.168.100.100`       |
| udma    | RC (1)          | Not set (error if set) | URMA\_RTP (0)            | `./urma_sample -m 1 -t 0 -d udma2`       | `./urma_sample -m 1 -t 0 -d udma2 -i 192.168.100.100`       |
| udma    | RM (0)          | Not set (error if set) | URMA\_CTP (1)            | `./urma_sample -m 0 -t 1 -d udma2`       | `./urma_sample -m 0 -t 1 -d udma2 -i 192.168.100.100`       |
| udma    | RC (1)          | Not set (error if set) | URMA\_CTP (1)            | `./urma_sample -m 1 -t 1 -d udma2`       | `./urma_sample -m 1 -t 1 -d udma2 -i 192.168.100.100`       |
| udma    | UM (2)          | Not set (error if set) | URMA\_UTP (2)            | `./urma_sample -m 2 -t 2 -d udma2`       | `./urma_sample -m 2 -t 2 -d udma2 -i 192.168.100.100`       |

Notes on trans\_mode:

- UM (2) is only valid on a non-bonding device together with `-t 2`.
- RS (3) is accepted on non-bonding devices with `-t 0` or `-t 1`. In the code it is created as RC with
  ordered delivery (`order_type = 1`) and `share_tp = 1`. It is rejected on bonding devices.

## 4. What the Sample Does

1. The client writes a message to the server's registered memory and polls for completion.
2. The client reads the message back from the server's memory and prints it.
3. The client posts a receive buffer, then sends a message to the server.
4. The server receives the message, posts a new receive buffer, and sends a response back.
5. The client receives the response, prints it, and exits. The server prints the content of its segment
   every second until you press Enter.

