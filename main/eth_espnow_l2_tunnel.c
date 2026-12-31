/* Ethernet Layer 2 tunnel over ESP-NOW v2.
 *
 * SPDX-License-Identifier: MIT
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "esp_log.h"
#include "esp_eth.h"
#include "esp_now.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "eth_espnow_l2_tunnel.h"

#ifndef CONFIG_ESPNOW_L2_CHANNEL
#define CONFIG_ESPNOW_L2_CHANNEL 1
#endif
#ifndef CONFIG_ESPNOW_L2_PEER_MAC
#define CONFIG_ESPNOW_L2_PEER_MAC "ff:ff:ff:ff:ff:ff"
#endif

#define ESPNOW_L2_QUEUE_LENGTH 12
#define ESPNOW_L2_HEADER_LEN 10
#define ESPNOW_L2_CHUNK_LEN (ESP_NOW_MAX_DATA_LEN_V2 - ESPNOW_L2_HEADER_LEN)
#define ESPNOW_L2_MAX_FRAME_LEN 1518
#define ESPNOW_L2_TX_TIMEOUT_MS 100
#define ESPNOW_L2_TX_RETRIES 3
#define ESPNOW_L2_REASSEMBLY_TIMEOUT_MS 250
#define ESPNOW_L2_BEACON_INTERVAL_MS 500
#define ESPNOW_L2_RX_CONTEXT_COUNT 8
#define ESPNOW_L2_FRAME 0
#define ESPNOW_L2_HUB_BEACON 1

static const char *TAG = "espnow_l2";

typedef struct {
    uint8_t *buffer;
    uint16_t length;
} espnow_l2_packet_t;

typedef struct {
    bool active;
    uint8_t source[ESP_NOW_ETH_ALEN];
    uint16_t sequence;
    uint16_t frame_length;
    uint8_t fragment_count;
    uint8_t fragments_received;
    TickType_t last_fragment;
    uint8_t buffer[ESPNOW_L2_MAX_FRAME_LEN];
} espnow_l2_rx_context_t;

static esp_eth_handle_t s_eth_handle;
static QueueHandle_t s_tx_queue;
static QueueHandle_t s_rx_queue;
static SemaphoreHandle_t s_send_done;
static TaskHandle_t s_tx_task;
static TaskHandle_t s_rx_task;
static volatile bool s_ethernet_up;
static volatile esp_now_send_status_t s_send_status;
static uint8_t s_peer_mac[ESP_NOW_ETH_ALEN];
static uint8_t s_tx_mac[ESP_NOW_ETH_ALEN];
static uint8_t s_local_mac[ESP_NOW_ETH_ALEN];
static uint16_t s_tx_sequence;
static espnow_l2_rx_context_t s_rx_contexts[ESPNOW_L2_RX_CONTEXT_COUNT];
static bool s_broadcast_peer;
static bool s_tx_broadcast_peer;
static bool s_peer_known;
static portMUX_TYPE s_peer_lock = portMUX_INITIALIZER_UNLOCKED;

#if CONFIG_ESPNOW_L2_HUB
#define ESPNOW_L2_IS_HUB 1
#else
#define ESPNOW_L2_IS_HUB 0
#endif

#if CONFIG_ESPNOW_L2_STAR_REMOTE
#define ESPNOW_L2_IS_STAR_REMOTE 1
#else
#define ESPNOW_L2_IS_STAR_REMOTE 0
#endif

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static bool parse_peer_mac(const char *text, uint8_t mac[ESP_NOW_ETH_ALEN])
{
    if (text == NULL || strlen(text) != 17) {
        return false;
    }
    for (size_t i = 0; i < ESP_NOW_ETH_ALEN; i++) {
        const size_t offset = i * 3;
        const int high = hex_value(text[offset]);
        const int low = hex_value(text[offset + 1]);
        if (high < 0 || low < 0 || (i < ESP_NOW_ETH_ALEN - 1 && text[offset + 2] != ':')) {
            return false;
        }
        mac[i] = (uint8_t)((high << 4) | low);
    }

    static const uint8_t broadcast[ESP_NOW_ETH_ALEN] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    static const uint8_t zero[ESP_NOW_ETH_ALEN] = { 0 };
    return memcmp(mac, broadcast, sizeof(broadcast)) == 0 ||
           ((mac[0] & 1) == 0 && memcmp(mac, zero, sizeof(zero)) != 0);
}

static uint16_t read_be16(const uint8_t *buffer)
{
    return (uint16_t)(((uint16_t)buffer[0] << 8) | buffer[1]);
}

static void write_be16(uint8_t *buffer, uint16_t value)
{
    buffer[0] = (uint8_t)(value >> 8);
    buffer[1] = (uint8_t)value;
}

static bool copy_peer_mac(uint8_t mac[ESP_NOW_ETH_ALEN])
{
    bool known;
    portENTER_CRITICAL(&s_peer_lock);
    known = s_peer_known;
    if (known) {
        memcpy(mac, s_peer_mac, ESP_NOW_ETH_ALEN);
    }
    portEXIT_CRITICAL(&s_peer_lock);
    return known;
}

static bool learn_star_hub(const uint8_t mac[ESP_NOW_ETH_ALEN])
{
#if ESPNOW_L2_IS_STAR_REMOTE
    if (!s_broadcast_peer) {
        return false;
    }

    portENTER_CRITICAL(&s_peer_lock);
    const bool already_known = s_peer_known;
    const bool is_same_peer = already_known &&
                              memcmp(s_peer_mac, mac, ESP_NOW_ETH_ALEN) == 0;
    portEXIT_CRITICAL(&s_peer_lock);
    if (already_known) {
        return is_same_peer;
    }

    portENTER_CRITICAL(&s_peer_lock);
    if (!s_peer_known) {
        memcpy(s_peer_mac, mac, ESP_NOW_ETH_ALEN);
        s_peer_known = true;
    }
    const bool learned_same_peer = memcmp(s_peer_mac, mac, ESP_NOW_ETH_ALEN) == 0;
    portEXIT_CRITICAL(&s_peer_lock);
    if (learned_same_peer) {
        ESP_LOGI(TAG, "Discovered ESP-NOW hub %02x:%02x:%02x:%02x:%02x:%02x",
                 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    }
    return learned_same_peer;
#else
    (void)mac;
    return false;
#endif
}

static void send_done_callback(const esp_now_send_info_t *tx_info,
                               esp_now_send_status_t status)
{
    (void)tx_info;
    s_send_status = status;
    xSemaphoreGive(s_send_done);
}

static bool send_fragment(const uint8_t *data, size_t length)
{
    uint8_t peer_mac[ESP_NOW_ETH_ALEN];
    if (ESPNOW_L2_IS_HUB) {
        memcpy(peer_mac, s_tx_mac, sizeof(peer_mac));
    } else if (ESPNOW_L2_IS_STAR_REMOTE) {
        if (!copy_peer_mac(peer_mac)) {
            return false;
        }
        if (!esp_now_is_peer_exist(peer_mac)) {
            esp_now_peer_info_t peer = { 0 };
            memcpy(peer.peer_addr, peer_mac, sizeof(peer.peer_addr));
            peer.channel = CONFIG_ESPNOW_L2_CHANNEL;
            peer.ifidx = WIFI_IF_STA;
            esp_err_t err = esp_now_add_peer(&peer);
            if (err != ESP_OK) {
                ESP_LOGW(TAG, "Could not add ESP-NOW hub peer: %s", esp_err_to_name(err));
                return false;
            }
        }
    } else {
        memcpy(peer_mac, s_tx_mac, sizeof(peer_mac));
    }

    for (int attempt = 0; attempt < ESPNOW_L2_TX_RETRIES; attempt++) {
        xSemaphoreTake(s_send_done, 0);
        esp_err_t err = esp_now_send(peer_mac, data, length);
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "ESP-NOW send request failed: %s", esp_err_to_name(err));
            vTaskDelay(pdMS_TO_TICKS(10 * (attempt + 1)));
            continue;
        }

        if (xSemaphoreTake(s_send_done, pdMS_TO_TICKS(ESPNOW_L2_TX_TIMEOUT_MS)) == pdTRUE) {
            if (s_send_status == ESP_NOW_SEND_SUCCESS || s_tx_broadcast_peer) {
                return true;
            }
        }
        vTaskDelay(pdMS_TO_TICKS(10 * (attempt + 1)));
    }
    return false;
}

static void send_hub_beacon(void)
{
    uint8_t beacon[ESPNOW_L2_HEADER_LEN] = { 0 };
    beacon[0] = 'E';
    beacon[1] = 'L';
    beacon[2] = 1;
    beacon[9] = ESPNOW_L2_HUB_BEACON;
    if (!send_fragment(beacon, sizeof(beacon))) {
        ESP_LOGD(TAG, "ESP-NOW hub beacon send failed");
    }
}

static void ethernet_to_espnow_task(void *arg)
{
    (void)arg;
    espnow_l2_packet_t packet;
    uint8_t encoded[ESP_NOW_MAX_DATA_LEN_V2];
    TickType_t next_beacon = xTaskGetTickCount();

    while (true) {
        TickType_t wait = portMAX_DELAY;
        if (ESPNOW_L2_IS_HUB) {
            const TickType_t now = xTaskGetTickCount();
            if (now >= next_beacon) {
                send_hub_beacon();
                next_beacon = xTaskGetTickCount() +
                              pdMS_TO_TICKS(ESPNOW_L2_BEACON_INTERVAL_MS);
            } else {
                wait = next_beacon - now;
            }
        }
        if (xQueueReceive(s_tx_queue, &packet, wait) != pdTRUE) {
            continue;
        }

        if (ESPNOW_L2_IS_STAR_REMOTE) {
            uint8_t peer_mac[ESP_NOW_ETH_ALEN];
            int waits = 0;
            while (!copy_peer_mac(peer_mac) && waits < 50) {
                vTaskDelay(pdMS_TO_TICKS(100));
                waits++;
            }
            if (!copy_peer_mac(peer_mac)) {
                ESP_LOGW(TAG, "No ESP-NOW hub discovered; dropping Ethernet frame");
                free(packet.buffer);
                continue;
            }
        }

        const uint16_t sequence = s_tx_sequence++;
        const uint8_t fragments =
            (uint8_t)((packet.length + ESPNOW_L2_CHUNK_LEN - 1) / ESPNOW_L2_CHUNK_LEN);
        bool sent = true;
        for (uint8_t fragment = 0; fragment < fragments; fragment++) {
            const uint16_t offset = fragment * ESPNOW_L2_CHUNK_LEN;
            const uint16_t remaining = packet.length - offset;
            const uint16_t chunk = remaining > ESPNOW_L2_CHUNK_LEN
                                       ? ESPNOW_L2_CHUNK_LEN
                                       : remaining;
            encoded[0] = 'E';
            encoded[1] = 'L';
            encoded[2] = 1;
            write_be16(encoded + 3, sequence);
            write_be16(encoded + 5, packet.length);
            encoded[7] = fragment;
            encoded[8] = fragments;
            encoded[9] = ESPNOW_L2_FRAME;
            memcpy(encoded + ESPNOW_L2_HEADER_LEN, packet.buffer + offset, chunk);

            if (!send_fragment(encoded, ESPNOW_L2_HEADER_LEN + chunk)) {
                sent = false;
                break;
            }
        }
        if (!sent) {
            ESP_LOGW(TAG, "Dropped Ethernet frame after ESP-NOW retries");
        }
        free(packet.buffer);
    }
}

static void espnow_to_ethernet_task(void *arg)
{
    (void)arg;
    espnow_l2_packet_t packet;

    while (true) {
        if (xQueueReceive(s_rx_queue, &packet, portMAX_DELAY) != pdTRUE) {
            continue;
        }
        if (s_ethernet_up) {
            esp_err_t err = esp_eth_transmit(s_eth_handle, packet.buffer, packet.length);
            if (err != ESP_OK) {
                ESP_LOGW(TAG, "Ethernet transmit failed: %s", esp_err_to_name(err));
            }
        }
        free(packet.buffer);
    }
}

static espnow_l2_rx_context_t *find_rx_context(const uint8_t source[ESP_NOW_ETH_ALEN],
                                               uint16_t sequence,
                                               uint16_t frame_length,
                                               uint8_t fragment_count,
                                               uint8_t fragment,
                                               TickType_t now)
{
    espnow_l2_rx_context_t *available = NULL;
    for (size_t i = 0; i < ESPNOW_L2_RX_CONTEXT_COUNT; i++) {
        espnow_l2_rx_context_t *context = &s_rx_contexts[i];
        if (context->active &&
            now - context->last_fragment > pdMS_TO_TICKS(ESPNOW_L2_REASSEMBLY_TIMEOUT_MS)) {
            context->active = false;
        }
        if (!context->active) {
            if (available == NULL) {
                available = context;
            }
            continue;
        }
        if (memcmp(context->source, source, ESP_NOW_ETH_ALEN) != 0 ||
            context->sequence != sequence) {
            continue;
        }
        if (context->frame_length == frame_length &&
            context->fragment_count == fragment_count) {
            return context;
        }
        if (fragment != 0) {
            return NULL;
        }
        context->active = false;
        available = context;
    }

    if (fragment != 0 || available == NULL) {
        return NULL;
    }
    memset(available, 0, sizeof(*available));
    available->active = true;
    memcpy(available->source, source, ESP_NOW_ETH_ALEN);
    available->sequence = sequence;
    available->frame_length = frame_length;
    available->fragment_count = fragment_count;
    return available;
}

static bool accept_data_source(const uint8_t source[ESP_NOW_ETH_ALEN])
{
#if ESPNOW_L2_IS_HUB
    (void)source;
    return true;
#elif ESPNOW_L2_IS_STAR_REMOTE
    uint8_t peer[ESP_NOW_ETH_ALEN];
    bool known = copy_peer_mac(peer);
    if (!known && s_broadcast_peer) {
        if (!learn_star_hub(source)) {
            return false;
        }
        known = copy_peer_mac(peer);
    }
    return known && memcmp(source, peer, ESP_NOW_ETH_ALEN) == 0;
#else
    return s_broadcast_peer || memcmp(source, s_peer_mac, ESP_NOW_ETH_ALEN) == 0;
#endif
}

static void receive_callback(const esp_now_recv_info_t *info,
                             const uint8_t *data,
                             int data_length)
{
    if (info == NULL || info->src_addr == NULL || data == NULL ||
        data_length < ESPNOW_L2_HEADER_LEN) {
        return;
    }
    if (memcmp(info->src_addr, s_local_mac, ESP_NOW_ETH_ALEN) == 0 ||
        data[0] != 'E' || data[1] != 'L' || data[2] != 1) {
        return;
    }

    if (data[9] == ESPNOW_L2_HUB_BEACON) {
#if ESPNOW_L2_IS_STAR_REMOTE
        if (data_length == ESPNOW_L2_HEADER_LEN && s_broadcast_peer) {
            learn_star_hub(info->src_addr);
        }
#endif
        return;
    }
    if (data[9] != ESPNOW_L2_FRAME) {
        return;
    }

    const uint16_t sequence = read_be16(data + 3);
    const uint16_t frame_length = read_be16(data + 5);
    const uint8_t fragment = data[7];
    const uint8_t fragment_count = data[8];
    if (frame_length < 14 || frame_length > ESPNOW_L2_MAX_FRAME_LEN ||
        fragment_count == 0 ||
        fragment_count != (frame_length + ESPNOW_L2_CHUNK_LEN - 1) / ESPNOW_L2_CHUNK_LEN ||
        fragment >= fragment_count) {
        return;
    }

    const uint16_t offset = fragment * ESPNOW_L2_CHUNK_LEN;
    const uint16_t expected_length =
        frame_length - offset > ESPNOW_L2_CHUNK_LEN
            ? ESPNOW_L2_CHUNK_LEN
            : frame_length - offset;
    if (data_length != ESPNOW_L2_HEADER_LEN + expected_length) {
        return;
    }
    if (!accept_data_source(info->src_addr)) {
        return;
    }

    const TickType_t now = xTaskGetTickCount();
    espnow_l2_rx_context_t *context =
        find_rx_context(info->src_addr, sequence, frame_length,
                        fragment_count, fragment, now);
    if (context == NULL) {
        return;
    }

    const uint8_t fragment_bit = (uint8_t)(1U << fragment);
    if (context->fragments_received & fragment_bit) {
        if (memcmp(context->buffer + offset, data + ESPNOW_L2_HEADER_LEN,
                   expected_length) != 0) {
            context->active = false;
        } else {
            context->last_fragment = now;
        }
        return;
    }
    memcpy(context->buffer + offset, data + ESPNOW_L2_HEADER_LEN, expected_length);
    context->fragments_received |= fragment_bit;
    context->last_fragment = now;

    const uint8_t all_fragments = (uint8_t)((1U << fragment_count) - 1U);
    if (context->fragments_received != all_fragments) {
        return;
    }

    uint8_t *frame = malloc(context->frame_length);
    if (frame == NULL) {
        ESP_LOGW(TAG, "No memory for received Ethernet frame");
        context->active = false;
        return;
    }
    memcpy(frame, context->buffer, context->frame_length);
    espnow_l2_packet_t packet = {
        .buffer = frame,
        .length = context->frame_length,
    };
    if (s_rx_queue == NULL) {
        free(frame);
        context->active = false;
        return;
    }
    if (xQueueSend(s_rx_queue, &packet, 0) != pdTRUE) {
        ESP_LOGW(TAG, "ESP-NOW-to-Ethernet queue full; dropping frame");
        free(frame);
    }
    context->active = false;
}

esp_err_t eth_espnow_l2_tunnel_eth_input(esp_eth_handle_t eth_handle,
                                         uint8_t *buffer,
                                         uint32_t length,
                                         void *priv)
{
    (void)eth_handle;
    (void)priv;

    if (buffer == NULL || length < 14 || length > ESPNOW_L2_MAX_FRAME_LEN) {
        free(buffer);
        return ESP_ERR_INVALID_SIZE;
    }
    if (s_tx_queue == NULL) {
        free(buffer);
        return ESP_ERR_INVALID_STATE;
    }

    espnow_l2_packet_t packet = {
        .buffer = buffer,
        .length = (uint16_t)length,
    };
    if (xQueueSend(s_tx_queue, &packet, 0) != pdTRUE) {
        ESP_LOGW(TAG, "Ethernet-to-ESP-NOW queue full; dropping frame");
        free(buffer);
        return ESP_FAIL;
    }
    return ESP_OK;
}

esp_err_t eth_espnow_l2_tunnel_init(esp_eth_handle_t eth_handle)
{
    if (eth_handle == NULL || s_tx_queue != NULL) {
        return ESP_ERR_INVALID_STATE;
    }
#if ESPNOW_L2_IS_HUB
    memset(s_peer_mac, 0xff, sizeof(s_peer_mac));
#else
    if (!parse_peer_mac(CONFIG_ESPNOW_L2_PEER_MAC, s_peer_mac)) {
        ESP_LOGE(TAG, "Invalid ESP-NOW peer MAC: %s", CONFIG_ESPNOW_L2_PEER_MAC);
        return ESP_ERR_INVALID_ARG;
    }
#endif
    s_broadcast_peer = (s_peer_mac[0] == 0xff && s_peer_mac[1] == 0xff &&
                        s_peer_mac[2] == 0xff && s_peer_mac[3] == 0xff &&
                        s_peer_mac[4] == 0xff && s_peer_mac[5] == 0xff);
#if ESPNOW_L2_IS_HUB
    memcpy(s_tx_mac, s_peer_mac, sizeof(s_tx_mac));
    s_tx_broadcast_peer = true;
    s_peer_known = false;
#else
    memcpy(s_tx_mac, s_peer_mac, sizeof(s_tx_mac));
    s_tx_broadcast_peer = s_broadcast_peer && !ESPNOW_L2_IS_STAR_REMOTE;
    s_peer_known = !s_broadcast_peer;
#endif

    esp_err_t err = esp_wifi_set_channel(CONFIG_ESPNOW_L2_CHANNEL, WIFI_SECOND_CHAN_NONE);
    if (err != ESP_OK) {
        return err;
    }
    err = esp_wifi_get_mac(WIFI_IF_STA, s_local_mac);
    if (err != ESP_OK) {
        return err;
    }
    err = esp_now_init();
    if (err != ESP_OK) {
        return err;
    }
    uint32_t version = 0;
    err = esp_now_get_version(&version);
    if (err != ESP_OK || version < 2) {
        ESP_LOGE(TAG, "ESP-NOW v2 support is required (reported version %lu)",
                 (unsigned long)version);
        esp_now_deinit();
        return err == ESP_OK ? ESP_ERR_NOT_SUPPORTED : err;
    }

    esp_now_peer_info_t peer = { 0 };
    const bool add_peer = ESPNOW_L2_IS_HUB ||
                          !(ESPNOW_L2_IS_STAR_REMOTE && s_broadcast_peer);
    if (add_peer) {
        if (ESPNOW_L2_IS_HUB) {
            memset(peer.peer_addr, 0xff, sizeof(peer.peer_addr));
        } else {
            memcpy(peer.peer_addr, s_peer_mac, sizeof(peer.peer_addr));
        }
        peer.channel = CONFIG_ESPNOW_L2_CHANNEL;
        peer.ifidx = WIFI_IF_STA;
        err = esp_now_add_peer(&peer);
        if (err != ESP_OK) {
            esp_now_deinit();
            return err;
        }
    }
    err = esp_eth_ioctl(eth_handle, ETH_CMD_S_PROMISCUOUS, (void *)true);
    if (err != ESP_OK) {
        esp_now_deinit();
        return err;
    }
    err = esp_eth_ioctl(eth_handle, ETH_CMD_S_ALL_MULTICAST, (void *)true);
    if (err != ESP_OK) {
        esp_eth_ioctl(eth_handle, ETH_CMD_S_PROMISCUOUS, (void *)false);
        esp_now_deinit();
        return err;
    }

    s_eth_handle = eth_handle;
    s_tx_queue = xQueueCreate(ESPNOW_L2_QUEUE_LENGTH, sizeof(espnow_l2_packet_t));
    s_rx_queue = xQueueCreate(ESPNOW_L2_QUEUE_LENGTH, sizeof(espnow_l2_packet_t));
    s_send_done = xSemaphoreCreateBinary();
    if (s_tx_queue == NULL || s_rx_queue == NULL || s_send_done == NULL) {
        err = ESP_ERR_NO_MEM;
        goto init_failed;
    }
    if (xTaskCreate(ethernet_to_espnow_task, "eth_espnow_tx", 4096, NULL,
                    tskIDLE_PRIORITY + 2, &s_tx_task) != pdPASS) {
        err = ESP_ERR_NO_MEM;
        goto init_failed;
    }
    if (xTaskCreate(espnow_to_ethernet_task, "espnow_eth_tx", 3072, NULL,
                    tskIDLE_PRIORITY + 2, &s_rx_task) != pdPASS) {
        vTaskDelete(s_tx_task);
        s_tx_task = NULL;
        err = ESP_ERR_NO_MEM;
        goto init_failed;
    }
    err = esp_now_register_recv_cb(receive_callback);
    if (err != ESP_OK) {
        goto init_failed;
    }
    err = esp_now_register_send_cb(send_done_callback);
    if (err != ESP_OK) {
        goto init_failed;
    }

    ESP_LOGI(TAG, "ESP-NOW v%lu Layer 2 tunnel on channel %d",
             (unsigned long)version, CONFIG_ESPNOW_L2_CHANNEL);
#if ESPNOW_L2_IS_HUB
    ESP_LOGI(TAG, "Hub role: accepting remote nodes and broadcasting Ethernet frames");
#elif ESPNOW_L2_IS_STAR_REMOTE
    ESP_LOGI(TAG, "Star remote role: %s",
             s_broadcast_peer ? "waiting to discover hub" : "using configured hub peer");
#else
    ESP_LOGI(TAG, "Peer MAC: %02x:%02x:%02x:%02x:%02x:%02x",
             s_peer_mac[0], s_peer_mac[1], s_peer_mac[2],
             s_peer_mac[3], s_peer_mac[4], s_peer_mac[5]);
#endif
    ESP_LOGI(TAG, "Local Wi-Fi MAC: %02x:%02x:%02x:%02x:%02x:%02x",
             s_local_mac[0], s_local_mac[1], s_local_mac[2],
             s_local_mac[3], s_local_mac[4], s_local_mac[5]);
    return ESP_OK;

init_failed:
    if (s_tx_task != NULL) {
        vTaskDelete(s_tx_task);
        s_tx_task = NULL;
    }
    if (s_rx_task != NULL) {
        vTaskDelete(s_rx_task);
        s_rx_task = NULL;
    }
    if (s_tx_queue != NULL) {
        vQueueDelete(s_tx_queue);
        s_tx_queue = NULL;
    }
    if (s_rx_queue != NULL) {
        vQueueDelete(s_rx_queue);
        s_rx_queue = NULL;
    }
    if (s_send_done != NULL) {
        vSemaphoreDelete(s_send_done);
        s_send_done = NULL;
    }
    esp_now_unregister_send_cb();
    esp_now_unregister_recv_cb();
    esp_now_deinit();
    esp_eth_ioctl(eth_handle, ETH_CMD_S_ALL_MULTICAST, (void *)false);
    esp_eth_ioctl(eth_handle, ETH_CMD_S_PROMISCUOUS, (void *)false);
    return err;
}

void eth_espnow_l2_tunnel_set_ethernet_link(bool up)
{
    s_ethernet_up = up;
}
