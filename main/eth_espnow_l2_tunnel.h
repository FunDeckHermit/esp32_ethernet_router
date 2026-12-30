/* Ethernet Layer 2 tunnel over ESP-NOW v2.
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

esp_err_t eth_espnow_l2_tunnel_init(esp_eth_handle_t eth_handle);
void eth_espnow_l2_tunnel_set_ethernet_link(bool up);
esp_err_t eth_espnow_l2_tunnel_eth_input(esp_eth_handle_t eth_handle,
                                         uint8_t *buffer,
                                         uint32_t length,
                                         void *priv);

#ifdef __cplusplus
}
#endif
