/* Transparent Wi-Fi STA to Ethernet Layer 2 forwarding.
 *
 * SPDX-License-Identifier: MIT
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "esp_log.h"
#include "esp_eth.h"
#include "esp_wifi.h"
#include "esp_private/wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"

#include "eth_sta_l2_gateway.h"

#define L2_QUEUE_LENGTH 40
#define L2_QUEUE_TIMEOUT_MS 100
#define L2_TX_RETRY_COUNT 8

static const char *TAG = "sta_eth_l2";

typedef struct {
    uint8_t *buffer;
    uint32_t length;
} l2_packet_t;

static esp_eth_handle_t s_eth_handle;
static QueueHandle_t s_tx_queue;
static volatile bool s_ethernet_up;
static volatile bool s_wifi_up;
static bool s_downstream_mac_known;
static volatile bool s_downstream_mac_applied;
static bool s_other_mac_warned;
static uint8_t s_downstream_mac[6];

static bool valid_source_mac(const uint8_t *mac)
{
    static const uint8_t zero_mac[6] = { 0 };
    return (mac[0] & 1) == 0 && memcmp(mac, zero_mac, sizeof(zero_mac)) != 0;
}

static esp_err_t wifi_to_ethernet(void *buffer, uint16_t length, void *eb)
{
    if (s_wifi_up && s_ethernet_up && length >= 14) {
        esp_err_t err = esp_eth_transmit(s_eth_handle, buffer, length);
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "Ethernet transmit failed: %s", esp_err_to_name(err));
        }
    }
    esp_wifi_internal_free_rx_buffer(eb);
    return ESP_OK;
}

esp_err_t eth_sta_l2_gateway_eth_input(esp_eth_handle_t eth_handle,
                                       uint8_t *buffer,
                                       uint32_t length,
                                       void *priv)
{
    (void)eth_handle;
    (void)priv;

    if (buffer == NULL || length < 14) {
        free(buffer);
        return ESP_ERR_INVALID_SIZE;
    }
    if (s_tx_queue == NULL) {
        free(buffer);
        return ESP_ERR_INVALID_STATE;
    }

    l2_packet_t packet = {
        .buffer = buffer,
        .length = length,
    };
    if (xQueueSend(s_tx_queue, &packet, pdMS_TO_TICKS(L2_QUEUE_TIMEOUT_MS)) != pdTRUE) {
        ESP_LOGW(TAG, "Ethernet-to-Wi-Fi queue full; dropping frame");
        free(buffer);
        return ESP_FAIL;
    }
    return ESP_OK;
}

static void ethernet_to_wifi_task(void *arg)
{
    (void)arg;
    l2_packet_t packet;

    while (true) {
        if (xQueueReceive(s_tx_queue, &packet, portMAX_DELAY) != pdTRUE) {
            continue;
        }

        const uint8_t *source_mac = packet.buffer + 6;
        if (!s_downstream_mac_known) {
            if (!valid_source_mac(source_mac)) {
                ESP_LOGW(TAG, "Dropping frame with invalid source MAC");
                free(packet.buffer);
                continue;
            }
            memcpy(s_downstream_mac, source_mac, sizeof(s_downstream_mac));
            s_downstream_mac_known = true;
            ESP_LOGI(TAG, "Using downstream MAC %02x:%02x:%02x:%02x:%02x:%02x",
                     s_downstream_mac[0], s_downstream_mac[1], s_downstream_mac[2],
                     s_downstream_mac[3], s_downstream_mac[4], s_downstream_mac[5]);
        } else if (memcmp(source_mac, s_downstream_mac, sizeof(s_downstream_mac)) != 0) {
            if (!s_other_mac_warned) {
                ESP_LOGW(TAG, "Only one downstream MAC is supported; additional source MACs are dropped");
                s_other_mac_warned = true;
            }
            free(packet.buffer);
            continue;
        }

        if (s_wifi_up && s_ethernet_up) {
            if (!s_downstream_mac_applied) {
                esp_err_t err = esp_wifi_set_mac(WIFI_IF_STA, s_downstream_mac);
                if (err != ESP_OK) {
                    ESP_LOGE(TAG, "Failed to clone downstream MAC onto Wi-Fi STA: %s",
                             esp_err_to_name(err));
                    free(packet.buffer);
                    continue;
                }
                s_downstream_mac_applied = true;
            }

            esp_err_t err = ESP_FAIL;
            for (int retry = 0; retry < L2_TX_RETRY_COUNT; retry++) {
                err = esp_wifi_internal_tx(WIFI_IF_STA, packet.buffer, packet.length);
                if (err == ESP_OK) {
                    break;
                }
                vTaskDelay(pdMS_TO_TICKS(2 * (retry + 1)));
            }
            if (err != ESP_OK) {
                ESP_LOGW(TAG, "Wi-Fi transmit failed: %s", esp_err_to_name(err));
            }
        }
        free(packet.buffer);
    }
}

esp_err_t eth_sta_l2_gateway_init(esp_eth_handle_t eth_handle)
{
    if (eth_handle == NULL || s_tx_queue != NULL) {
        return ESP_ERR_INVALID_STATE;
    }

    esp_err_t err = esp_eth_ioctl(eth_handle, ETH_CMD_S_PROMISCUOUS, (void *)true);
    if (err != ESP_OK) {
        return err;
    }
    err = esp_eth_ioctl(eth_handle, ETH_CMD_S_ALL_MULTICAST, (void *)true);
    if (err != ESP_OK) {
        esp_eth_ioctl(eth_handle, ETH_CMD_S_PROMISCUOUS, (void *)false);
        return err;
    }

    s_tx_queue = xQueueCreate(L2_QUEUE_LENGTH, sizeof(l2_packet_t));
    if (s_tx_queue == NULL) {
        esp_eth_ioctl(eth_handle, ETH_CMD_S_ALL_MULTICAST, (void *)false);
        esp_eth_ioctl(eth_handle, ETH_CMD_S_PROMISCUOUS, (void *)false);
        return ESP_ERR_NO_MEM;
    }
    if (xTaskCreate(ethernet_to_wifi_task, "sta_eth_l2_tx", 3072, NULL,
                    tskIDLE_PRIORITY + 2, NULL) != pdPASS) {
        vQueueDelete(s_tx_queue);
        s_tx_queue = NULL;
        esp_eth_ioctl(eth_handle, ETH_CMD_S_ALL_MULTICAST, (void *)false);
        esp_eth_ioctl(eth_handle, ETH_CMD_S_PROMISCUOUS, (void *)false);
        return ESP_ERR_NO_MEM;
    }

    s_eth_handle = eth_handle;
    return ESP_OK;
}

void eth_sta_l2_gateway_set_ethernet_link(bool up)
{
    s_ethernet_up = up;
}

esp_err_t eth_sta_l2_gateway_set_wifi_link(bool up)
{
    if (!up) {
        s_wifi_up = false;
        s_downstream_mac_applied = false;
        return esp_wifi_internal_reg_rxcb(WIFI_IF_STA, NULL);
    }

    esp_err_t err = esp_wifi_internal_reg_rxcb(WIFI_IF_STA, wifi_to_ethernet);
    if (err == ESP_OK) {
        s_wifi_up = true;
    }
    return err;
}
