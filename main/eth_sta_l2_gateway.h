/* Transparent Wi-Fi STA to Ethernet Layer 2 forwarding.
 *
 * SPDX-License-Identifier: MIT
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "esp_eth.h"
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

esp_err_t eth_sta_l2_gateway_init(esp_eth_handle_t eth_handle);
void eth_sta_l2_gateway_set_ethernet_link(bool up);
esp_err_t eth_sta_l2_gateway_set_wifi_link(bool up);
esp_err_t eth_sta_l2_gateway_eth_input(esp_eth_handle_t eth_handle,
                                       uint8_t *buffer,
                                       uint32_t length,
                                       void *priv);

#ifdef __cplusplus
}
#endif
