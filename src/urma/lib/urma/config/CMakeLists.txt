# SPDX-License-Identifier: MIT
# Copyright (c) Huawei Technologies Co., Ltd. 2021-2025. All rights reserved.

install(FILES "${CMAKE_SOURCE_DIR}/urma/lib/urma/config/urma.conf"
    DESTINATION /etc/rsyslog.d/
    PERMISSIONS OWNER_WRITE OWNER_READ)
install(FILES "${CMAKE_SOURCE_DIR}/urma/lib/urma/config/urma"
    DESTINATION /etc/logrotate.d/
    PERMISSIONS OWNER_WRITE OWNER_READ)
install(PROGRAMS "${CMAKE_SOURCE_DIR}/urma/lib/urma/config/urma-logrotate"
    DESTINATION /etc/cron.hourly/
    PERMISSIONS OWNER_WRITE OWNER_READ OWNER_EXECUTE GROUP_READ GROUP_EXECUTE WORLD_READ WORLD_EXECUTE)
