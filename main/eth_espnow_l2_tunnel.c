/* Ethernet Layer 2 tunnel over ESP-NOW v2.
 *
 * SPDX-License-Identifier: MIT
 */

#include <stdbool.h>
#include <stdint.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include "esp_log.h"
#include "esp_eth.h"
#include "esp_now.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "esp_wireguard.h"
#include "driver/gpio.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "nvs.h"

#include "eth_espnow_l2_tunnel.h"

#ifndef CONFIG_ESPNOW_L2_CHANNEL
#define CONFIG_ESPNOW_L2_CHANNEL 1
#endif
#ifndef CONFIG_ESPNOW_L2_PEER_MAC
#define CONFIG_ESPNOW_L2_PEER_MAC "ff:ff:ff:ff:ff:ff"
#endif
#ifndef CONFIG_ESPNOW_L2_PAIRING_REQUIRED
#define CONFIG_ESPNOW_L2_PAIRING_REQUIRED 0
#endif
#ifndef CONFIG_ESPNOW_L2_ENCRYPTION_REQUIRED
#define CONFIG_ESPNOW_L2_ENCRYPTION_REQUIRED 1
#endif
#ifndef CONFIG_ESPNOW_L2_PAIR_BUTTON_GPIO
#define CONFIG_ESPNOW_L2_PAIR_BUTTON_GPIO -1
#endif
#ifndef CONFIG_ESPNOW_L2_PAIR_LED_GPIO
#define CONFIG_ESPNOW_L2_PAIR_LED_GPIO -1
#endif
#ifndef CONFIG_ESPNOW_L2_PAIR_LED_ACTIVE_LOW
#define CONFIG_ESPNOW_L2_PAIR_LED_ACTIVE_LOW 0
#endif
#ifndef CONFIG_ESPNOW_L2_HUB_WEB_UI
#define CONFIG_ESPNOW_L2_HUB_WEB_UI 0
#endif
#ifndef CONFIG_ESPNOW_L2_MESH
#define CONFIG_ESPNOW_L2_MESH 0
#endif
#ifndef CONFIG_ESPNOW_L2_MESH_CHANNEL_HOP
#define CONFIG_ESPNOW_L2_MESH_CHANNEL_HOP 0
#endif
#ifndef CONFIG_ESPNOW_L2_MESH_CHANNEL_HOP_INTERVAL_SECONDS
#define CONFIG_ESPNOW_L2_MESH_CHANNEL_HOP_INTERVAL_SECONDS 30
#endif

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

#if CONFIG_ESPNOW_L2_MESH
#define ESPNOW_L2_IS_MESH 1
#else
#define ESPNOW_L2_IS_MESH 0
#endif

#define ESPNOW_L2_QUEUE_LENGTH 12
#define ESPNOW_L2_CONTROL_QUEUE_LENGTH 4
#define ESPNOW_L2_HEADER_LEN 10
#define ESPNOW_L2_CHUNK_LEN (ESP_NOW_MAX_DATA_LEN_V2 - ESPNOW_L2_HEADER_LEN)
#define ESPNOW_L2_MAX_FRAME_LEN 1518
#define ESPNOW_L2_ENCRYPTED_HEADER_LEN (ESPNOW_L2_HEADER_LEN + sizeof(uint64_t))
#define ESPNOW_L2_ENCRYPTED_CHUNK_LEN \
    (ESP_NOW_MAX_DATA_LEN_V2 - ESPNOW_L2_ENCRYPTED_HEADER_LEN - 16)
#define ESPNOW_L2_TX_TIMEOUT_MS 100
#define ESPNOW_L2_TX_RETRIES 3
#define ESPNOW_L2_REASSEMBLY_TIMEOUT_MS 250
#define ESPNOW_L2_BEACON_INTERVAL_MS 500
#define ESPNOW_L2_RX_CONTEXT_COUNT 8
#define ESPNOW_L2_MESH_HEADER_LEN 9
#define ESPNOW_L2_MESH_MAX_HOPS 4
#define ESPNOW_L2_MESH_SEEN_COUNT 64
#define ESPNOW_L2_MESH_SEEN_TIMEOUT_MS 5000
#define ESPNOW_L2_MESH_BEACON_LEN 42
#define ESPNOW_L2_MESH_NEIGHBOR_COUNT 16
#define ESPNOW_L2_MESH_ROUTE_COUNT 64
#define ESPNOW_L2_MESH_NEIGHBOR_TIMEOUT_MS 2500
#define ESPNOW_L2_MESH_ROUTE_TIMEOUT_MS 60000
#define ESPNOW_L2_MESH_CHANNEL_SCAN_MS 600
#define ESPNOW_L2_MESH_BEACON_INTERVAL_MS 500
#define ESPNOW_L2_MESH_COORDINATOR_LEASE_MS 10000
#define ESPNOW_L2_MESH_CHANNEL_ANNOUNCE_MS 5000
#define ESPNOW_L2_PAIR_WINDOW_MS 60000
#define ESPNOW_L2_PAIR_BEACON_TIMEOUT_MS 1500
#define ESPNOW_L2_PAIR_REQUEST_INTERVAL_MS 500
#define ESPNOW_L2_MAX_REMOTES 16
#define ESPNOW_L2_FRAME 0
#define ESPNOW_L2_HUB_BEACON 1
#define ESPNOW_L2_PAIR_REQUEST 2
#define ESPNOW_L2_PAIR_ACCEPT 3
#define ESPNOW_L2_KEY_HELLO 4
#define ESPNOW_L2_ENCRYPTED_FRAME 5
#define ESPNOW_L2_NVS_NAMESPACE "espnow_l2"
#define ESPNOW_L2_NVS_PAIR_REQUIRED "require_pair"
#define ESPNOW_L2_NVS_ENCRYPT_DATA "encrypt_data"
#define ESPNOW_L2_NVS_REMOTE_LIST "remote_macs"
#define ESPNOW_L2_NVS_REMOTE_PAIRED "remote_paired"
#define ESPNOW_L2_NVS_HUB_MAC "hub_mac"
#define ESPNOW_L2_MAX_WIRE_LEN \
    (ESPNOW_L2_MAX_FRAME_LEN + ESPNOW_L2_MESH_HEADER_LEN)

static const char *TAG = "espnow_l2";

typedef struct {
    uint8_t *buffer;
    uint16_t length;
    uint16_t mesh_sequence;
    bool mesh_relay;
    uint8_t mesh_ingress[ESP_NOW_ETH_ALEN];
} espnow_l2_packet_t;

typedef struct {
    bool active;
    uint8_t source[ESP_NOW_ETH_ALEN];
    uint16_t sequence;
    uint16_t frame_length;
    uint8_t fragment_count;
    uint8_t fragments_received;
    bool encrypted;
    TickType_t last_fragment;
    uint8_t buffer[ESPNOW_L2_MAX_WIRE_LEN];
} espnow_l2_rx_context_t;

typedef struct {
    bool active;
    uint8_t origin[ESP_NOW_ETH_ALEN];
    uint16_t sequence;
    TickType_t seen_at;
} espnow_l2_mesh_seen_t;

#if ESPNOW_L2_IS_MESH
typedef struct {
    bool active;
    uint8_t mac[ESP_NOW_ETH_ALEN];
    uint8_t root_mac[ESP_NOW_ETH_ALEN];
    uint8_t orchestrator_mac[ESP_NOW_ETH_ALEN];
    uint8_t parent_mac[ESP_NOW_ETH_ALEN];
    uint8_t layer;
    uint8_t child_count;
    int8_t rssi;
    uint32_t node_online_seconds;
    uint32_t coordinator_online_age;
    uint8_t coordinator_lease_units;
    bool root_gateway;
    TickType_t last_seen;
} espnow_l2_mesh_neighbor_t;

typedef struct {
    bool active;
    uint8_t ethernet_mac[ESP_NOW_ETH_ALEN];
    uint8_t next_hop[ESP_NOW_ETH_ALEN];
    TickType_t last_seen;
} espnow_l2_mesh_route_t;
#endif

typedef struct {
    uint8_t destination[ESP_NOW_ETH_ALEN];
} espnow_l2_control_t;

typedef struct {
    bool active;
    bool keys_ready;
    uint8_t mac[ESP_NOW_ETH_ALEN];
    char public_key[ESP_WIREGUARD_KEY_B64_SIZE];
    uint8_t tx_key[32];
    uint8_t rx_key[32];
    uint64_t tx_counter;
    uint64_t rx_highest;
    uint64_t rx_bitmap;
} espnow_l2_security_peer_t;

static esp_eth_handle_t s_eth_handle;
static QueueHandle_t s_tx_queue;
static QueueHandle_t s_rx_queue;
static QueueHandle_t s_control_queue;
static SemaphoreHandle_t s_send_done;
static TaskHandle_t s_tx_task;
static TaskHandle_t s_rx_task;
static volatile bool s_ethernet_up;
static volatile esp_now_send_status_t s_send_status;
static uint8_t s_peer_mac[ESP_NOW_ETH_ALEN];
static uint8_t s_tx_mac[ESP_NOW_ETH_ALEN];
static uint8_t s_local_mac[ESP_NOW_ETH_ALEN];
static uint16_t s_tx_sequence;
static uint16_t s_mesh_sequence;
static espnow_l2_rx_context_t s_rx_contexts[ESPNOW_L2_RX_CONTEXT_COUNT];
#if ESPNOW_L2_IS_MESH
static espnow_l2_mesh_neighbor_t s_mesh_neighbors[ESPNOW_L2_MESH_NEIGHBOR_COUNT];
static espnow_l2_mesh_route_t s_mesh_routes[ESPNOW_L2_MESH_ROUTE_COUNT];
static portMUX_TYPE s_mesh_lock = portMUX_INITIALIZER_UNLOCKED;
static uint8_t s_mesh_root_mac[ESP_NOW_ETH_ALEN];
static uint8_t s_mesh_orchestrator_mac[ESP_NOW_ETH_ALEN];
static uint8_t s_mesh_parent_mac[ESP_NOW_ETH_ALEN];
static uint8_t s_mesh_layer = UINT8_MAX;
static uint32_t s_mesh_coordinator_online_age;
static int64_t s_mesh_coordinator_age_at_us;
static TickType_t s_mesh_coordinator_lease_until;
static uint8_t s_mesh_channel_switch_target;
static TickType_t s_mesh_channel_switch_at;
#if CONFIG_ESPNOW_L2_MESH_CHANNEL_HOP
static TickType_t s_mesh_next_channel_switch;
#endif
static uint8_t s_mesh_scan_channel;
static TickType_t s_mesh_next_channel_scan;
static int64_t s_mesh_root_connected_at_us;
#endif
static espnow_l2_mesh_seen_t s_mesh_seen[ESPNOW_L2_MESH_SEEN_COUNT];
static size_t s_mesh_seen_next;
static portMUX_TYPE s_mesh_seen_lock = portMUX_INITIALIZER_UNLOCKED;
static bool s_broadcast_peer;
static bool s_tx_broadcast_peer;
static bool s_peer_known;
static portMUX_TYPE s_peer_lock = portMUX_INITIALIZER_UNLOCKED;
static uint8_t s_allowed_remotes[ESPNOW_L2_MAX_REMOTES][ESP_NOW_ETH_ALEN];
static size_t s_allowed_remote_count;
static espnow_l2_security_peer_t s_security_peers[ESPNOW_L2_MAX_REMOTES];
static portMUX_TYPE s_security_lock = portMUX_INITIALIZER_UNLOCKED;
static char s_private_key[ESP_WIREGUARD_KEY_B64_SIZE];
static char s_public_key[ESP_WIREGUARD_KEY_B64_SIZE];
static bool s_data_encryption_required = CONFIG_ESPNOW_L2_ENCRYPTION_REQUIRED != 0;
static TickType_t s_next_key_hello;
static bool s_pairing_dirty;
static bool s_remote_paired;
static bool s_remote_pairing_dirty;
static bool s_pairing_required = CONFIG_ESPNOW_L2_PAIRING_REQUIRED != 0;
static volatile bool s_pairing_window_open;
static volatile bool s_hub_pairing_open;
static TickType_t s_pairing_window_expiry;
static TickType_t s_hub_pairing_last_seen;
static TickType_t s_pairing_retry_at;
static TickType_t s_next_policy_check;
static int s_pair_button_previous_level = 1;
static TickType_t s_pair_led_last_toggle;
static bool s_pair_led_state;

static bool copy_security_tx_key(const uint8_t mac[ESP_NOW_ETH_ALEN],
                                 uint8_t key[32],
                                 uint64_t *nonce);
static bool send_fragment_to_peer(const uint8_t peer_mac[ESP_NOW_ETH_ALEN],
                                  const uint8_t *data,
                                  size_t length);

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

static uint32_t read_be32(const uint8_t *buffer)
{
    return ((uint32_t)buffer[0] << 24) |
           ((uint32_t)buffer[1] << 16) |
           ((uint32_t)buffer[2] << 8) |
           (uint32_t)buffer[3];
}

static void write_be32(uint8_t *buffer, uint32_t value)
{
    buffer[0] = (uint8_t)(value >> 24);
    buffer[1] = (uint8_t)(value >> 16);
    buffer[2] = (uint8_t)(value >> 8);
    buffer[3] = (uint8_t)value;
}

static uint64_t read_le64(const uint8_t *buffer)
{
    uint64_t value = 0;
    for (size_t i = 0; i < sizeof(value); i++) {
        value |= (uint64_t)buffer[i] << (8U * i);
    }
    return value;
}

static void write_le64(uint8_t *buffer, uint64_t value)
{
    for (size_t i = 0; i < sizeof(value); i++) {
        buffer[i] = (uint8_t)(value >> (8U * i));
    }
}

#if ESPNOW_L2_IS_MESH
static bool mesh_mac_is_zero(const uint8_t mac[ESP_NOW_ETH_ALEN])
{
    static const uint8_t zero[ESP_NOW_ETH_ALEN] = { 0 };
    return memcmp(mac, zero, sizeof(zero)) == 0;
}

static bool mesh_root_precedes(const uint8_t candidate[ESP_NOW_ETH_ALEN],
                               uint32_t candidate_age,
                               const uint8_t current[ESP_NOW_ETH_ALEN],
                               uint32_t current_age)
{
    if (mesh_mac_is_zero(current)) {
        return !mesh_mac_is_zero(candidate);
    }
    if (candidate_age != current_age) {
        return candidate_age > current_age;
    }
    return memcmp(candidate, current, ESP_NOW_ETH_ALEN) < 0;
}

static uint32_t mesh_current_coordinator_age(TickType_t now)
{
    (void)now;
    uint32_t age = s_mesh_coordinator_online_age;
    if (!mesh_mac_is_zero(s_mesh_orchestrator_mac)) {
        age += (uint32_t)((esp_timer_get_time() -
                           s_mesh_coordinator_age_at_us) / 100000);
    }
    return age;
}

static uint32_t mesh_own_root_age(TickType_t now)
{
    (void)now;
    return (uint32_t)((esp_timer_get_time() - s_mesh_root_connected_at_us) /
                      100000);
}

static bool mesh_is_local_coordinator(void)
{
    bool is_coordinator;
    portENTER_CRITICAL(&s_mesh_lock);
    is_coordinator =
        memcmp(s_mesh_orchestrator_mac, s_local_mac, ESP_NOW_ETH_ALEN) == 0;
    portEXIT_CRITICAL(&s_mesh_lock);
    return is_coordinator;
}

static bool mesh_accept_policy_from_peer(
    const uint8_t source[ESP_NOW_ETH_ALEN])
{
    bool accepted;
    portENTER_CRITICAL(&s_mesh_lock);
    accepted =
        memcmp(source, s_mesh_orchestrator_mac, ESP_NOW_ETH_ALEN) == 0 ||
        memcmp(source, s_mesh_parent_mac, ESP_NOW_ETH_ALEN) == 0;
    portEXIT_CRITICAL(&s_mesh_lock);
    return accepted;
}

static void mesh_learn_route(const uint8_t ethernet_mac[ESP_NOW_ETH_ALEN],
                             const uint8_t next_hop[ESP_NOW_ETH_ALEN])
{
    if ((ethernet_mac[0] & 1U) != 0 || mesh_mac_is_zero(ethernet_mac)) {
        return;
    }

    const TickType_t now = xTaskGetTickCount();
    portENTER_CRITICAL(&s_mesh_lock);
    espnow_l2_mesh_route_t *available = NULL;
    espnow_l2_mesh_route_t *oldest = NULL;
    for (size_t i = 0; i < ESPNOW_L2_MESH_ROUTE_COUNT; i++) {
        espnow_l2_mesh_route_t *route = &s_mesh_routes[i];
        if (route->active &&
            memcmp(route->ethernet_mac, ethernet_mac, ESP_NOW_ETH_ALEN) == 0) {
            available = route;
            break;
        }
        if (!route->active ||
            now - route->last_seen > pdMS_TO_TICKS(ESPNOW_L2_MESH_ROUTE_TIMEOUT_MS)) {
            available = route;
            break;
        }
        if (oldest == NULL || route->last_seen < oldest->last_seen) {
            oldest = route;
        }
    }
    if (available == NULL) {
        available = oldest;
    }
    if (available != NULL) {
        available->active = true;
        memcpy(available->ethernet_mac, ethernet_mac, ESP_NOW_ETH_ALEN);
        memcpy(available->next_hop, next_hop, ESP_NOW_ETH_ALEN);
        available->last_seen = now;
    }
    portEXIT_CRITICAL(&s_mesh_lock);
}

static bool mesh_lookup_route(const uint8_t ethernet_mac[ESP_NOW_ETH_ALEN],
                              uint8_t next_hop[ESP_NOW_ETH_ALEN])
{
    bool found = false;
    const TickType_t now = xTaskGetTickCount();
    portENTER_CRITICAL(&s_mesh_lock);
    for (size_t i = 0; i < ESPNOW_L2_MESH_ROUTE_COUNT; i++) {
        espnow_l2_mesh_route_t *route = &s_mesh_routes[i];
        if (route->active &&
            now - route->last_seen > pdMS_TO_TICKS(ESPNOW_L2_MESH_ROUTE_TIMEOUT_MS)) {
            route->active = false;
        }
        if (route->active &&
            memcmp(route->ethernet_mac, ethernet_mac, ESP_NOW_ETH_ALEN) == 0) {
            memcpy(next_hop, route->next_hop, ESP_NOW_ETH_ALEN);
            found = true;
            break;
        }
    }
    portEXIT_CRITICAL(&s_mesh_lock);
    return found;
}

static void mesh_expire_neighbor_routes(const uint8_t neighbor[ESP_NOW_ETH_ALEN])
{
    portENTER_CRITICAL(&s_mesh_lock);
    for (size_t i = 0; i < ESPNOW_L2_MESH_ROUTE_COUNT; i++) {
        if (s_mesh_routes[i].active &&
            memcmp(s_mesh_routes[i].next_hop, neighbor, ESP_NOW_ETH_ALEN) == 0) {
            s_mesh_routes[i].active = false;
        }
    }
    portEXIT_CRITICAL(&s_mesh_lock);
}

static void mesh_receive_beacon(const esp_now_recv_info_t *info,
                                const uint8_t *data)
{
    const uint8_t *root_mac = data + ESPNOW_L2_HEADER_LEN;
    const uint8_t *orchestrator_mac = root_mac + ESP_NOW_ETH_ALEN;
    const uint8_t *parent_mac = orchestrator_mac + ESP_NOW_ETH_ALEN;
    const uint8_t layer = data[28];
    const uint8_t child_count = data[29];
    const uint8_t flags = data[30];
    const uint32_t node_online_seconds = read_be32(data + 31);
    const uint32_t coordinator_age = read_be32(data + 35);
    const uint8_t channel_target = data[39];
    const uint8_t channel_countdown = data[40];
    const uint8_t coordinator_lease_units = data[41];
    if (layer > ESPNOW_L2_MESH_MAX_HOPS ||
        mesh_mac_is_zero(root_mac) || mesh_mac_is_zero(orchestrator_mac) ||
        (info->src_addr[0] & 1U) != 0) {
        return;
    }

    const TickType_t now = xTaskGetTickCount();
    const int8_t rssi = info->rx_ctrl != NULL ? info->rx_ctrl->rssi : INT8_MIN;
    bool changed_coordinator = false;
    portENTER_CRITICAL(&s_mesh_lock);

    espnow_l2_mesh_neighbor_t *neighbor = NULL;
    espnow_l2_mesh_neighbor_t *available = NULL;
    for (size_t i = 0; i < ESPNOW_L2_MESH_NEIGHBOR_COUNT; i++) {
        espnow_l2_mesh_neighbor_t *candidate = &s_mesh_neighbors[i];
        if (candidate->active &&
            memcmp(candidate->mac, info->src_addr, ESP_NOW_ETH_ALEN) == 0) {
            neighbor = candidate;
            break;
        }
        if (!candidate->active ||
            now - candidate->last_seen > pdMS_TO_TICKS(ESPNOW_L2_MESH_NEIGHBOR_TIMEOUT_MS)) {
            available = candidate;
        }
    }
    if (neighbor == NULL) {
        neighbor = available;
    }
    if (neighbor == NULL) {
        portEXIT_CRITICAL(&s_mesh_lock);
        return;
    }
    memset(neighbor, 0, sizeof(*neighbor));
    neighbor->active = true;
    memcpy(neighbor->mac, info->src_addr, ESP_NOW_ETH_ALEN);
    memcpy(neighbor->root_mac, root_mac, ESP_NOW_ETH_ALEN);
    memcpy(neighbor->orchestrator_mac, orchestrator_mac, ESP_NOW_ETH_ALEN);
    memcpy(neighbor->parent_mac, parent_mac, ESP_NOW_ETH_ALEN);
    neighbor->layer = layer;
    neighbor->child_count = child_count;
    neighbor->rssi = rssi;
    neighbor->node_online_seconds = node_online_seconds;
    neighbor->coordinator_online_age = coordinator_age;
    neighbor->coordinator_lease_units = coordinator_lease_units;
    neighbor->root_gateway = (flags & 1U) != 0;
    neighbor->last_seen = now;

    const bool coordinator_expired =
        !mesh_mac_is_zero(s_mesh_orchestrator_mac) &&
        (int32_t)(now - s_mesh_coordinator_lease_until) >= 0;
    if (coordinator_expired) {
        memset(s_mesh_orchestrator_mac, 0, ESP_NOW_ETH_ALEN);
        memset(s_mesh_root_mac, 0, ESP_NOW_ETH_ALEN);
        s_mesh_coordinator_online_age = 0;
        s_mesh_coordinator_age_at_us = esp_timer_get_time();
        if (ESPNOW_L2_IS_HUB && s_ethernet_up) {
            memcpy(s_mesh_orchestrator_mac, s_local_mac, ESP_NOW_ETH_ALEN);
            memcpy(s_mesh_root_mac, s_local_mac, ESP_NOW_ETH_ALEN);
            s_mesh_coordinator_online_age = mesh_own_root_age(now);
            s_mesh_coordinator_age_at_us = esp_timer_get_time();
            s_mesh_coordinator_lease_until =
                now + pdMS_TO_TICKS(ESPNOW_L2_MESH_COORDINATOR_LEASE_MS);
        }
        changed_coordinator = true;
    }

    const uint32_t current_age = mesh_current_coordinator_age(now);
    const bool same_coordinator =
        memcmp(orchestrator_mac, s_mesh_orchestrator_mac,
               ESP_NOW_ETH_ALEN) == 0;
    const bool candidate_is_valid = coordinator_lease_units > 0;
    if (candidate_is_valid &&
        (same_coordinator ||
         mesh_root_precedes(orchestrator_mac, coordinator_age,
                            s_mesh_orchestrator_mac, current_age))) {
        if (!same_coordinator) {
            changed_coordinator = true;
            s_mesh_coordinator_online_age = coordinator_age;
            s_mesh_coordinator_age_at_us = esp_timer_get_time();
            memcpy(s_mesh_orchestrator_mac, orchestrator_mac, ESP_NOW_ETH_ALEN);
            memcpy(s_mesh_root_mac, root_mac, ESP_NOW_ETH_ALEN);
        }
        const TickType_t lease =
            pdMS_TO_TICKS((uint32_t)coordinator_lease_units * 500U);
        s_mesh_coordinator_lease_until = now + lease;
        const bool selected_path_neighbor =
            memcmp(info->src_addr, s_mesh_orchestrator_mac,
                   ESP_NOW_ETH_ALEN) == 0 ||
            memcmp(info->src_addr, s_mesh_parent_mac,
                   ESP_NOW_ETH_ALEN) == 0;
        if (selected_path_neighbor && channel_countdown > 0 &&
            channel_target >= 1 && channel_target <= 13) {
            s_mesh_channel_switch_target = channel_target;
            s_mesh_channel_switch_at =
                now + pdMS_TO_TICKS((uint32_t)channel_countdown *
                                     ESPNOW_L2_MESH_BEACON_INTERVAL_MS);
        }
    }
    portEXIT_CRITICAL(&s_mesh_lock);
    if (changed_coordinator) {
        ESP_LOGI(TAG, "Mesh orchestrator selected: %02x:%02x:%02x:%02x:%02x:%02x",
                 s_mesh_orchestrator_mac[0], s_mesh_orchestrator_mac[1],
                 s_mesh_orchestrator_mac[2], s_mesh_orchestrator_mac[3],
                 s_mesh_orchestrator_mac[4], s_mesh_orchestrator_mac[5]);
    }
}

static void mesh_prune_neighbors(TickType_t now)
{
    uint8_t expired[ESPNOW_L2_MESH_NEIGHBOR_COUNT][ESP_NOW_ETH_ALEN];
    size_t expired_count = 0;
    portENTER_CRITICAL(&s_mesh_lock);
    for (size_t i = 0; i < ESPNOW_L2_MESH_NEIGHBOR_COUNT; i++) {
        espnow_l2_mesh_neighbor_t *neighbor = &s_mesh_neighbors[i];
        if (neighbor->active &&
            now - neighbor->last_seen >
                pdMS_TO_TICKS(ESPNOW_L2_MESH_NEIGHBOR_TIMEOUT_MS)) {
            memcpy(expired[expired_count++], neighbor->mac, ESP_NOW_ETH_ALEN);
            neighbor->active = false;
        }
    }
    portEXIT_CRITICAL(&s_mesh_lock);
    for (size_t i = 0; i < expired_count; i++) {
        mesh_expire_neighbor_routes(expired[i]);
    }
}

static void mesh_select_parent(TickType_t now)
{
    uint8_t selected_mac[ESP_NOW_ETH_ALEN] = { 0 };
    uint8_t selected_root[ESP_NOW_ETH_ALEN] = { 0 };
    uint8_t selected_layer = UINT8_MAX;
    uint8_t selected_rank = UINT8_MAX;
    uint8_t selected_children = UINT8_MAX;
    int8_t selected_rssi = INT8_MIN;
    const bool is_root = ESPNOW_L2_IS_HUB;
    bool root_online = is_root && s_ethernet_up;
    uint8_t old_parent[ESP_NOW_ETH_ALEN];

    portENTER_CRITICAL(&s_mesh_lock);
    if (!mesh_mac_is_zero(s_mesh_orchestrator_mac) &&
        (int32_t)(now - s_mesh_coordinator_lease_until) >= 0) {
        memset(s_mesh_orchestrator_mac, 0, ESP_NOW_ETH_ALEN);
        memset(s_mesh_root_mac, 0, ESP_NOW_ETH_ALEN);
        s_mesh_coordinator_online_age = 0;
        s_mesh_coordinator_age_at_us = esp_timer_get_time();
    }
    if (root_online && mesh_mac_is_zero(s_mesh_orchestrator_mac)) {
        memcpy(s_mesh_orchestrator_mac, s_local_mac, ESP_NOW_ETH_ALEN);
        memcpy(s_mesh_root_mac, s_local_mac, ESP_NOW_ETH_ALEN);
        s_mesh_coordinator_online_age = mesh_own_root_age(now);
        s_mesh_coordinator_age_at_us = esp_timer_get_time();
        s_mesh_coordinator_lease_until =
            now + pdMS_TO_TICKS(ESPNOW_L2_MESH_COORDINATOR_LEASE_MS);
    }
    if (root_online &&
        memcmp(s_mesh_orchestrator_mac, s_local_mac, ESP_NOW_ETH_ALEN) == 0) {
        s_mesh_coordinator_lease_until =
            now + pdMS_TO_TICKS(ESPNOW_L2_MESH_COORDINATOR_LEASE_MS);
    }
    if (root_online &&
        memcmp(s_mesh_orchestrator_mac, s_local_mac, ESP_NOW_ETH_ALEN) == 0) {
        s_mesh_layer = 0;
        memcpy(s_mesh_root_mac, s_local_mac, ESP_NOW_ETH_ALEN);
    } else {
        for (size_t i = 0; i < ESPNOW_L2_MESH_NEIGHBOR_COUNT; i++) {
            const espnow_l2_mesh_neighbor_t *candidate = &s_mesh_neighbors[i];
            if (!candidate->active ||
                now - candidate->last_seen >
                    pdMS_TO_TICKS(ESPNOW_L2_MESH_NEIGHBOR_TIMEOUT_MS) ||
                candidate->coordinator_lease_units == 0 ||
                memcmp(candidate->orchestrator_mac, s_mesh_orchestrator_mac,
                       ESP_NOW_ETH_ALEN) != 0 ||
                candidate->layer >= ESPNOW_L2_MESH_MAX_HOPS ||
                candidate->child_count >= ESPNOW_L2_MESH_NEIGHBOR_COUNT) {
                continue;
            }
            const uint8_t rank = candidate->root_gateway ? 0 : candidate->layer;
            if (rank < selected_rank ||
                (rank == selected_rank &&
                 candidate->child_count < selected_children) ||
                (rank == selected_rank &&
                 candidate->child_count == selected_children &&
                 candidate->rssi > selected_rssi)) {
                memcpy(selected_mac, candidate->mac, ESP_NOW_ETH_ALEN);
                memcpy(selected_root, candidate->root_mac, ESP_NOW_ETH_ALEN);
                selected_rank = rank;
                selected_layer = candidate->layer;
                selected_children = candidate->child_count;
                selected_rssi = candidate->rssi;
            }
        }
        if (selected_layer != UINT8_MAX) {
            s_mesh_layer = selected_layer + 1;
            if (!is_root || !root_online) {
                memcpy(s_mesh_root_mac, selected_root, ESP_NOW_ETH_ALEN);
            }
        } else {
            s_mesh_layer = UINT8_MAX;
        }
    }
    memcpy(old_parent, s_mesh_parent_mac, ESP_NOW_ETH_ALEN);
    const bool had_parent = !mesh_mac_is_zero(s_mesh_parent_mac);
    const bool has_parent = !mesh_mac_is_zero(selected_mac);
    const bool parent_changed =
        had_parent != has_parent ||
        (had_parent && has_parent &&
         memcmp(s_mesh_parent_mac, selected_mac, ESP_NOW_ETH_ALEN) != 0);
    if (parent_changed) {
        memcpy(s_mesh_parent_mac, selected_mac, ESP_NOW_ETH_ALEN);
    }
    portEXIT_CRITICAL(&s_mesh_lock);

    if (parent_changed && had_parent) {
        mesh_expire_neighbor_routes(old_parent);
    }
    if (is_root && root_online &&
        memcmp(s_mesh_orchestrator_mac, s_local_mac, ESP_NOW_ETH_ALEN) == 0) {
        return;
    }
    portENTER_CRITICAL(&s_peer_lock);
    if (has_parent) {
        memcpy(s_peer_mac, selected_mac, ESP_NOW_ETH_ALEN);
        s_peer_known = true;
    } else if (ESPNOW_L2_IS_MESH) {
        s_peer_known = false;
    }
    portEXIT_CRITICAL(&s_peer_lock);
    if (parent_changed) {
        if (has_parent) {
            ESP_LOGI(TAG, "Mesh upstream connection uses parent %02x:%02x:%02x:%02x:%02x:%02x at layer %u",
                     selected_mac[0], selected_mac[1], selected_mac[2],
                     selected_mac[3], selected_mac[4], selected_mac[5],
                     (unsigned)s_mesh_layer);
        } else {
            ESP_LOGW(TAG, "Mesh parent unavailable; entering idle recovery");
        }
    }
}

static uint8_t mesh_coordinator_lease_remaining(TickType_t now)
{
    uint8_t remaining = 0;
    portENTER_CRITICAL(&s_mesh_lock);
    if (!mesh_mac_is_zero(s_mesh_orchestrator_mac) &&
        (int32_t)(s_mesh_coordinator_lease_until - now) > 0) {
        const TickType_t ticks = s_mesh_coordinator_lease_until - now;
        const uint32_t units =
            (ticks * 2U + configTICK_RATE_HZ - 1U) / configTICK_RATE_HZ;
        remaining = units > UINT8_MAX ? UINT8_MAX : (uint8_t)units;
    }
    portEXIT_CRITICAL(&s_mesh_lock);
    return remaining;
}

static void mesh_channel_limits(uint8_t *first, uint8_t *last)
{
    *first = 1;
    *last = 13;
    wifi_country_t country;
    if (esp_wifi_get_country(&country) == ESP_OK &&
        country.schan >= 1 && country.schan <= 13 &&
        country.nchan > 0) {
        *first = country.schan;
        const uint16_t country_last =
            (uint16_t)country.schan + country.nchan - 1U;
        *last = country_last > 13 ? 13 : (uint8_t)country_last;
    }
}

static void mesh_service_channel(TickType_t now)
{
#if CONFIG_ESPNOW_L2_MESH_CHANNEL_HOP
    const bool coordinator =
        !mesh_mac_is_zero(s_mesh_orchestrator_mac) &&
        memcmp(s_mesh_orchestrator_mac, s_local_mac, ESP_NOW_ETH_ALEN) == 0;
    if (ESPNOW_L2_IS_HUB && s_ethernet_up && coordinator) {
        if (s_mesh_next_channel_switch == 0) {
            s_mesh_next_channel_switch =
                now + pdMS_TO_TICKS(CONFIG_ESPNOW_L2_MESH_CHANNEL_HOP_INTERVAL_SECONDS *
                                    1000U);
        }
        if (s_mesh_channel_switch_target == 0 &&
            (int32_t)(now - s_mesh_next_channel_switch) >= 0) {
            uint8_t current_channel = CONFIG_ESPNOW_L2_CHANNEL;
            uint8_t first_channel;
            uint8_t last_channel;
            mesh_channel_limits(&first_channel, &last_channel);
            wifi_second_chan_t second_channel;
            if (esp_wifi_get_channel(&current_channel, &second_channel) != ESP_OK) {
                current_channel = CONFIG_ESPNOW_L2_CHANNEL;
            }
            if (current_channel < first_channel || current_channel > last_channel) {
                current_channel = first_channel;
            }
            s_mesh_channel_switch_target = current_channel >= last_channel
                                               ? first_channel
                                               : current_channel + 1;
            s_mesh_channel_switch_at =
                now + pdMS_TO_TICKS(ESPNOW_L2_MESH_CHANNEL_ANNOUNCE_MS);
            s_mesh_next_channel_switch =
                s_mesh_channel_switch_at +
                pdMS_TO_TICKS(CONFIG_ESPNOW_L2_MESH_CHANNEL_HOP_INTERVAL_SECONDS *
                              1000U);
        }
    }
#endif

    if (s_mesh_channel_switch_target != 0 &&
        (int32_t)(now - s_mesh_channel_switch_at) >= 0) {
        const uint8_t target = s_mesh_channel_switch_target;
        esp_err_t err = esp_wifi_set_channel(target, WIFI_SECOND_CHAN_NONE);
        if (err == ESP_OK) {
            ESP_LOGI(TAG, "Mesh channel changed to %u", (unsigned)target);
            s_mesh_channel_switch_target = 0;
            s_mesh_channel_switch_at = 0;
        } else {
            ESP_LOGW(TAG, "Mesh channel change to %u failed: %s",
                     (unsigned)target, esp_err_to_name(err));
            s_mesh_channel_switch_at = now + pdMS_TO_TICKS(1000);
        }
    }

    const bool coordinator_known = !mesh_mac_is_zero(s_mesh_orchestrator_mac);
    if (!coordinator_known && (!ESPNOW_L2_IS_HUB || !s_ethernet_up) &&
        (int32_t)(now - s_mesh_next_channel_scan) >= 0) {
        uint8_t first_channel;
        uint8_t last_channel;
        mesh_channel_limits(&first_channel, &last_channel);
        if (s_mesh_scan_channel < first_channel ||
            s_mesh_scan_channel > last_channel) {
            s_mesh_scan_channel = CONFIG_ESPNOW_L2_CHANNEL;
        } else {
            s_mesh_scan_channel = s_mesh_scan_channel >= last_channel
                                      ? first_channel
                                      : s_mesh_scan_channel + 1;
        }
        esp_err_t err = esp_wifi_set_channel(s_mesh_scan_channel,
                                             WIFI_SECOND_CHAN_NONE);
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "Mesh recovery scan channel %u failed: %s",
                     (unsigned)s_mesh_scan_channel, esp_err_to_name(err));
        }
        s_mesh_next_channel_scan =
            now + pdMS_TO_TICKS(ESPNOW_L2_MESH_CHANNEL_SCAN_MS);
    }
}

static uint8_t mesh_child_count(TickType_t now)
{
    uint8_t count = 0;
    portENTER_CRITICAL(&s_mesh_lock);
    for (size_t i = 0; i < ESPNOW_L2_MESH_NEIGHBOR_COUNT; i++) {
        const espnow_l2_mesh_neighbor_t *neighbor = &s_mesh_neighbors[i];
        if (neighbor->active &&
            now - neighbor->last_seen <=
                pdMS_TO_TICKS(ESPNOW_L2_MESH_NEIGHBOR_TIMEOUT_MS) &&
            memcmp(neighbor->parent_mac, s_local_mac, ESP_NOW_ETH_ALEN) == 0) {
            count++;
        }
    }
    portEXIT_CRITICAL(&s_mesh_lock);
    return count;
}

static bool mesh_neighbor_is_live(const uint8_t mac[ESP_NOW_ETH_ALEN],
                                  TickType_t now)
{
    bool found = false;
    portENTER_CRITICAL(&s_mesh_lock);
    for (size_t i = 0; i < ESPNOW_L2_MESH_NEIGHBOR_COUNT; i++) {
        const espnow_l2_mesh_neighbor_t *neighbor = &s_mesh_neighbors[i];
        if (neighbor->active &&
            now - neighbor->last_seen <=
                pdMS_TO_TICKS(ESPNOW_L2_MESH_NEIGHBOR_TIMEOUT_MS) &&
            memcmp(neighbor->mac, mac, ESP_NOW_ETH_ALEN) == 0) {
            found = true;
            break;
        }
    }
    portEXIT_CRITICAL(&s_mesh_lock);
    return found;
}

static size_t mesh_select_frame_destinations(
    const espnow_l2_packet_t *packet,
    uint8_t destinations[ESPNOW_L2_MESH_NEIGHBOR_COUNT][ESP_NOW_ETH_ALEN])
{
    const uint16_t ethernet_offset =
        packet->mesh_relay ? ESPNOW_L2_MESH_HEADER_LEN : 0;
    if (packet->length < ethernet_offset + 14) {
        return 0;
    }

    const TickType_t now = xTaskGetTickCount();
    const uint8_t *destination = packet->buffer + ethernet_offset;
    const bool multicast = (destination[0] & 1U) != 0;
    const bool has_ingress = !mesh_mac_is_zero(packet->mesh_ingress);
    uint8_t parent[ESP_NOW_ETH_ALEN];
    portENTER_CRITICAL(&s_mesh_lock);
    memcpy(parent, s_mesh_parent_mac, ESP_NOW_ETH_ALEN);
    portEXIT_CRITICAL(&s_mesh_lock);

    if (!multicast) {
        uint8_t next_hop[ESP_NOW_ETH_ALEN];
        if (mesh_lookup_route(destination, next_hop)) {
            if (mesh_mac_is_zero(next_hop) ||
                (has_ingress &&
                 memcmp(next_hop, packet->mesh_ingress,
                        ESP_NOW_ETH_ALEN) == 0) ||
                !mesh_neighbor_is_live(next_hop, now)) {
                return 0;
            }
            memcpy(destinations[0], next_hop, ESP_NOW_ETH_ALEN);
            return 1;
        }
    }

    const bool arrived_from_parent =
        has_ingress && !mesh_mac_is_zero(parent) &&
        memcmp(parent, packet->mesh_ingress, ESP_NOW_ETH_ALEN) == 0;
    const bool forward_upstream =
        !multicast && !arrived_from_parent &&
        !ESPNOW_L2_IS_HUB && !mesh_mac_is_zero(parent);
    size_t count = 0;
    portENTER_CRITICAL(&s_mesh_lock);
    for (size_t i = 0; i < ESPNOW_L2_MESH_NEIGHBOR_COUNT; i++) {
        const espnow_l2_mesh_neighbor_t *neighbor = &s_mesh_neighbors[i];
        if (!neighbor->active ||
            now - neighbor->last_seen >
                pdMS_TO_TICKS(ESPNOW_L2_MESH_NEIGHBOR_TIMEOUT_MS) ||
            (has_ingress &&
             memcmp(neighbor->mac, packet->mesh_ingress,
                    ESP_NOW_ETH_ALEN) == 0)) {
            continue;
        }
        const bool is_parent =
            memcmp(neighbor->mac, parent, ESP_NOW_ETH_ALEN) == 0;
        const bool is_child =
            memcmp(neighbor->parent_mac, s_local_mac,
                   ESP_NOW_ETH_ALEN) == 0;
        if ((arrived_from_parent && !is_child) ||
            (forward_upstream && !is_parent)) {
            continue;
        }
        memcpy(destinations[count++], neighbor->mac, ESP_NOW_ETH_ALEN);
    }
    portEXIT_CRITICAL(&s_mesh_lock);
    return count;
}

static bool mesh_send_frame_fragment(
    const espnow_l2_packet_t *packet,
    const uint8_t *data,
    size_t length)
{
    uint8_t destinations[ESPNOW_L2_MESH_NEIGHBOR_COUNT][ESP_NOW_ETH_ALEN];
    const size_t count = mesh_select_frame_destinations(packet, destinations);
    bool sent = count == 0;
    for (size_t i = 0; i < count; i++) {
        if (send_fragment_to_peer(destinations[i], data, length)) {
            sent = true;
        }
    }
    return sent;
}
#endif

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

static bool pairing_window_is_open(void)
{
    bool open;
    portENTER_CRITICAL(&s_peer_lock);
    open = s_pairing_window_open;
    portEXIT_CRITICAL(&s_peer_lock);
    return open;
}

static bool remote_is_paired(void)
{
    bool paired;
    portENTER_CRITICAL(&s_peer_lock);
    paired = s_remote_paired;
    portEXIT_CRITICAL(&s_peer_lock);
    return paired;
}

static bool pairing_is_required(void)
{
    bool required;
    portENTER_CRITICAL(&s_peer_lock);
    required = s_pairing_required;
    portEXIT_CRITICAL(&s_peer_lock);
    return required;
}

static bool data_encryption_is_required(void)
{
    bool required;
    portENTER_CRITICAL(&s_peer_lock);
    required = s_data_encryption_required;
    portEXIT_CRITICAL(&s_peer_lock);
    return required;
}

static bool hub_pairing_is_open(void)
{
    bool open;
    const TickType_t now = xTaskGetTickCount();
    portENTER_CRITICAL(&s_peer_lock);
    open = s_hub_pairing_open &&
           now - s_hub_pairing_last_seen <=
               pdMS_TO_TICKS(ESPNOW_L2_PAIR_BEACON_TIMEOUT_MS);
    portEXIT_CRITICAL(&s_peer_lock);
    return open;
}

static bool remote_is_authorized(const uint8_t mac[ESP_NOW_ETH_ALEN])
{
#if ESPNOW_L2_IS_HUB
    bool authorized = false;
    portENTER_CRITICAL(&s_peer_lock);
    for (size_t i = 0; i < s_allowed_remote_count; i++) {
        if (memcmp(s_allowed_remotes[i], mac, ESP_NOW_ETH_ALEN) == 0) {
            authorized = true;
            break;
        }
    }
    portEXIT_CRITICAL(&s_peer_lock);
    return authorized;
#else
    (void)mac;
    return true;
#endif
}

static bool mark_remote_paired(const uint8_t hub_mac[ESP_NOW_ETH_ALEN])
{
#if ESPNOW_L2_IS_STAR_REMOTE
    uint8_t configured_hub[ESP_NOW_ETH_ALEN];
    if (!copy_peer_mac(configured_hub) ||
        memcmp(configured_hub, hub_mac, ESP_NOW_ETH_ALEN) != 0) {
        return false;
    }

    portENTER_CRITICAL(&s_peer_lock);
    s_remote_paired = true;
    s_remote_pairing_dirty = true;
    portEXIT_CRITICAL(&s_peer_lock);
    ESP_LOGI(TAG, "Pairing accepted by hub");
    return true;
#else
    (void)hub_mac;
    return false;
#endif
}

static bool authorize_remote(const uint8_t mac[ESP_NOW_ETH_ALEN])
{
#if ESPNOW_L2_IS_HUB
    bool added = false;
    portENTER_CRITICAL(&s_peer_lock);
    for (size_t i = 0; i < s_allowed_remote_count; i++) {
        if (memcmp(s_allowed_remotes[i], mac, ESP_NOW_ETH_ALEN) == 0) {
            portEXIT_CRITICAL(&s_peer_lock);
            return true;
        }
    }
    if ((!s_pairing_required || s_pairing_window_open) &&
        s_allowed_remote_count < ESPNOW_L2_MAX_REMOTES) {
        memcpy(s_allowed_remotes[s_allowed_remote_count], mac, ESP_NOW_ETH_ALEN);
        s_allowed_remote_count++;
        s_pairing_dirty = true;
        added = true;
    }
    portEXIT_CRITICAL(&s_peer_lock);

    if (!added) {
        ESP_LOGW(TAG, "Pairing list full; rejecting remote %02x:%02x:%02x:%02x:%02x:%02x",
                 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    } else {
        ESP_LOGI(TAG, "Paired remote %02x:%02x:%02x:%02x:%02x:%02x",
                 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    }
    return added;
#else
    (void)mac;
    return false;
#endif
}

static esp_err_t load_pairing_state(void)
{
#if ESPNOW_L2_IS_HUB
    nvs_handle_t nvs;
    esp_err_t err = nvs_open(ESPNOW_L2_NVS_NAMESPACE, NVS_READONLY, &nvs);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        return ESP_OK;
    }
    if (err != ESP_OK) {
        return err;
    }

    uint8_t require_pairing = s_pairing_required ? 1 : 0;
    err = nvs_get_u8(nvs, ESPNOW_L2_NVS_PAIR_REQUIRED, &require_pairing);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        err = ESP_OK;
    } else if (err == ESP_OK && require_pairing <= 1) {
        s_pairing_required = require_pairing != 0;
    } else if (err == ESP_OK) {
        err = ESP_ERR_INVALID_RESPONSE;
    }
    uint8_t encrypt_data = s_data_encryption_required ? 1 : 0;
    if (err == ESP_OK) {
        esp_err_t encryption_err =
            nvs_get_u8(nvs, ESPNOW_L2_NVS_ENCRYPT_DATA, &encrypt_data);
        if (encryption_err == ESP_ERR_NVS_NOT_FOUND) {
            encryption_err = ESP_OK;
        } else if (encryption_err == ESP_OK && encrypt_data <= 1) {
            s_data_encryption_required = encrypt_data != 0;
        } else if (encryption_err == ESP_OK) {
            encryption_err = ESP_ERR_INVALID_RESPONSE;
        }
        err = encryption_err;
    }
    if (err == ESP_OK) {
        size_t length = sizeof(s_allowed_remotes);
        err = nvs_get_blob(nvs, ESPNOW_L2_NVS_REMOTE_LIST, s_allowed_remotes, &length);
        if (err == ESP_ERR_NVS_NOT_FOUND) {
            err = ESP_OK;
        } else if (err == ESP_OK) {
            if (length > sizeof(s_allowed_remotes) || length % ESP_NOW_ETH_ALEN != 0) {
                err = ESP_ERR_INVALID_SIZE;
            } else {
                s_allowed_remote_count = length / ESP_NOW_ETH_ALEN;
            }
        }
    }
    nvs_close(nvs);
    return err;
#elif ESPNOW_L2_IS_STAR_REMOTE
    nvs_handle_t nvs;
    esp_err_t err = nvs_open(ESPNOW_L2_NVS_NAMESPACE, NVS_READONLY, &nvs);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        return ESP_OK;
    }
    if (err != ESP_OK) {
        return err;
    }

    uint8_t paired = 0;
    err = nvs_get_u8(nvs, ESPNOW_L2_NVS_REMOTE_PAIRED, &paired);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        err = ESP_OK;
    } else if (err == ESP_OK && paired != 0) {
        uint8_t hub_mac[ESP_NOW_ETH_ALEN];
        size_t length = sizeof(hub_mac);
        err = nvs_get_blob(nvs, ESPNOW_L2_NVS_HUB_MAC, hub_mac, &length);
        if (err == ESP_OK && length != sizeof(hub_mac)) {
            err = ESP_ERR_INVALID_SIZE;
        }
        if (err == ESP_OK &&
            (!s_broadcast_peer && memcmp(s_peer_mac, hub_mac, sizeof(hub_mac)) != 0)) {
            err = ESP_ERR_INVALID_STATE;
        }
        if (err == ESP_OK) {
            memcpy(s_peer_mac, hub_mac, sizeof(hub_mac));
            s_peer_known = true;
            s_remote_paired = true;
        }
    }
    nvs_close(nvs);
    return err;
#else
    return ESP_OK;
#endif
}

static void persist_pairing_state(void)
{
#if ESPNOW_L2_IS_HUB || ESPNOW_L2_IS_STAR_REMOTE
    const TickType_t now = xTaskGetTickCount();
    if (s_pairing_retry_at != 0 &&
        now - s_pairing_retry_at < pdMS_TO_TICKS(1000)) {
        return;
    }

#if ESPNOW_L2_IS_HUB
    uint8_t remotes[sizeof(s_allowed_remotes)];
    size_t remote_count;
    portENTER_CRITICAL(&s_peer_lock);
    if (!s_pairing_dirty) {
        portEXIT_CRITICAL(&s_peer_lock);
        return;
    }
    remote_count = s_allowed_remote_count;
    memcpy(remotes, s_allowed_remotes, remote_count * ESP_NOW_ETH_ALEN);
    portEXIT_CRITICAL(&s_peer_lock);

    nvs_handle_t nvs;
    esp_err_t err = nvs_open(ESPNOW_L2_NVS_NAMESPACE, NVS_READWRITE, &nvs);
    if (err == ESP_OK) {
        if (remote_count == 0) {
            err = nvs_erase_key(nvs, ESPNOW_L2_NVS_REMOTE_LIST);
            if (err == ESP_ERR_NVS_NOT_FOUND) {
                err = ESP_OK;
            }
        } else {
            err = nvs_set_blob(nvs, ESPNOW_L2_NVS_REMOTE_LIST, remotes,
                               remote_count * ESP_NOW_ETH_ALEN);
        }
        if (err == ESP_OK) {
            err = nvs_commit(nvs);
        }
        nvs_close(nvs);
    }
    if (err == ESP_OK) {
        portENTER_CRITICAL(&s_peer_lock);
        if (remote_count == s_allowed_remote_count &&
            memcmp(remotes, s_allowed_remotes, remote_count * ESP_NOW_ETH_ALEN) == 0) {
            s_pairing_dirty = false;
        }
        portEXIT_CRITICAL(&s_peer_lock);
    } else {
        ESP_LOGE(TAG, "Could not save paired remote list: %s", esp_err_to_name(err));
        s_pairing_retry_at = now;
    }
#elif ESPNOW_L2_IS_STAR_REMOTE
    uint8_t hub_mac[ESP_NOW_ETH_ALEN];
    portENTER_CRITICAL(&s_peer_lock);
    const bool dirty = s_remote_pairing_dirty;
    const bool paired = s_remote_paired;
    const bool known = s_peer_known;
    if (known) {
        memcpy(hub_mac, s_peer_mac, sizeof(hub_mac));
    }
    portEXIT_CRITICAL(&s_peer_lock);
    if (!dirty || !paired || !known) {
        return;
    }

    nvs_handle_t nvs;
    esp_err_t err = nvs_open(ESPNOW_L2_NVS_NAMESPACE, NVS_READWRITE, &nvs);
    if (err == ESP_OK) {
        err = nvs_set_u8(nvs, ESPNOW_L2_NVS_REMOTE_PAIRED, 1);
        if (err == ESP_OK) {
            err = nvs_set_blob(nvs, ESPNOW_L2_NVS_HUB_MAC, hub_mac, sizeof(hub_mac));
        }
        if (err == ESP_OK) {
            err = nvs_commit(nvs);
        }
        nvs_close(nvs);
    }
    if (err == ESP_OK) {
        portENTER_CRITICAL(&s_peer_lock);
        s_remote_pairing_dirty = false;
        portEXIT_CRITICAL(&s_peer_lock);
    } else {
        ESP_LOGE(TAG, "Could not save paired hub: %s", esp_err_to_name(err));
        s_pairing_retry_at = now;
    }
#endif
#endif
}

static void refresh_hub_pairing_policy(void)
{
#if ESPNOW_L2_IS_HUB
#if ESPNOW_L2_IS_MESH
    if (!mesh_is_local_coordinator()) {
        return;
    }
#endif
    const TickType_t now = xTaskGetTickCount();
    if ((int32_t)(now - s_next_policy_check) < 0) {
        return;
    }
    s_next_policy_check = now + pdMS_TO_TICKS(2000);

    nvs_handle_t nvs;
    esp_err_t err = nvs_open(ESPNOW_L2_NVS_NAMESPACE, NVS_READONLY, &nvs);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        return;
    }
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Could not read pairing policy: %s", esp_err_to_name(err));
        return;
    }
    uint8_t required = 0;
    bool have_pairing_policy = false;
    esp_err_t pairing_err = nvs_get_u8(nvs, ESPNOW_L2_NVS_PAIR_REQUIRED, &required);
    if (pairing_err == ESP_ERR_NVS_NOT_FOUND) {
        pairing_err = ESP_OK;
    } else if (pairing_err == ESP_OK) {
        have_pairing_policy = true;
        if (required > 1) pairing_err = ESP_ERR_INVALID_RESPONSE;
    }
    uint8_t encrypt_data = data_encryption_is_required() ? 1 : 0;
    bool have_encryption_policy = false;
    esp_err_t encryption_err =
        nvs_get_u8(nvs, ESPNOW_L2_NVS_ENCRYPT_DATA, &encrypt_data);
    if (encryption_err == ESP_ERR_NVS_NOT_FOUND) {
        encryption_err = ESP_OK;
    } else if (encryption_err == ESP_OK) {
        have_encryption_policy = true;
        if (encrypt_data > 1) encryption_err = ESP_ERR_INVALID_RESPONSE;
    }
    nvs_close(nvs);
    if (pairing_err != ESP_OK || encryption_err != ESP_OK) {
        ESP_LOGE(TAG, "Invalid ESP-NOW access policy in NVS");
        return;
    }
    portENTER_CRITICAL(&s_peer_lock);
    if (have_pairing_policy) {
        s_pairing_required = required != 0;
    }
    if (have_encryption_policy) {
        s_data_encryption_required = encrypt_data != 0;
    }
    portEXIT_CRITICAL(&s_peer_lock);
#endif
}

static esp_err_t initialize_pairing_io(void)
{
    esp_err_t err;
#if CONFIG_ESPNOW_L2_PAIR_BUTTON_GPIO >= 0
#if CONFIG_ESPNOW_L2_PAIR_LED_GPIO >= 0
    if (CONFIG_ESPNOW_L2_PAIR_BUTTON_GPIO == CONFIG_ESPNOW_L2_PAIR_LED_GPIO) {
        ESP_LOGE(TAG, "Pairing button and LED cannot use the same GPIO");
        return ESP_ERR_INVALID_ARG;
    }
#endif
    gpio_config_t button_config = {
        .pin_bit_mask = 1ULL << CONFIG_ESPNOW_L2_PAIR_BUTTON_GPIO,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    err = gpio_config(&button_config);
    if (err != ESP_OK) {
        return err;
    }
    s_pair_button_previous_level = gpio_get_level(CONFIG_ESPNOW_L2_PAIR_BUTTON_GPIO);
#endif
#if CONFIG_ESPNOW_L2_PAIR_LED_GPIO >= 0
    gpio_config_t led_config = {
        .pin_bit_mask = 1ULL << CONFIG_ESPNOW_L2_PAIR_LED_GPIO,
        .mode = GPIO_MODE_OUTPUT,
        .pull_up_en = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    err = gpio_config(&led_config);
    if (err != ESP_OK) {
        return err;
    }
    const int inactive_level = CONFIG_ESPNOW_L2_PAIR_LED_ACTIVE_LOW ? 1 : 0;
    gpio_set_level(CONFIG_ESPNOW_L2_PAIR_LED_GPIO, inactive_level);
#endif
    return ESP_OK;
}

static esp_err_t validate_pairing_policy(void)
{
    if (s_pairing_required && CONFIG_ESPNOW_L2_PAIR_BUTTON_GPIO < 0) {
        ESP_LOGE(TAG, "Button pairing requires a configured pairing button GPIO");
        return ESP_ERR_INVALID_ARG;
    }
    return ESP_OK;
}

static void update_pairing_io(void)
{
    const TickType_t now = xTaskGetTickCount();
#if CONFIG_ESPNOW_L2_PAIR_BUTTON_GPIO >= 0
    const int button_level = gpio_get_level(CONFIG_ESPNOW_L2_PAIR_BUTTON_GPIO);
    if (s_pair_button_previous_level != 0 && button_level == 0) {
        portENTER_CRITICAL(&s_peer_lock);
        s_pairing_window_open = true;
        s_pairing_window_expiry =
            now + pdMS_TO_TICKS(ESPNOW_L2_PAIR_WINDOW_MS);
        portEXIT_CRITICAL(&s_peer_lock);
        ESP_LOGI(TAG, "Pairing window open for 60 seconds");
    }
    s_pair_button_previous_level = button_level;
#endif
    bool window_closed = false;
    portENTER_CRITICAL(&s_peer_lock);
    if (s_pairing_window_open &&
        (int32_t)(now - s_pairing_window_expiry) >= 0) {
        s_pairing_window_open = false;
        window_closed = true;
    }
    if (s_hub_pairing_open &&
        now - s_hub_pairing_last_seen >
            pdMS_TO_TICKS(ESPNOW_L2_PAIR_BEACON_TIMEOUT_MS)) {
        s_hub_pairing_open = false;
    }
    const bool window_open = s_pairing_window_open;
    const bool paired = s_remote_paired;
    const bool peer_known = s_peer_known;
    const bool any_authorized_remotes = s_allowed_remote_count != 0;
    portEXIT_CRITICAL(&s_peer_lock);
    if (window_closed) {
        ESP_LOGI(TAG, "Pairing window closed");
    }

#if CONFIG_ESPNOW_L2_PAIR_LED_GPIO >= 0
    bool led_on;
    if (window_open) {
        const bool blink_state =
            ((now / pdMS_TO_TICKS(250)) & 1U) != 0;
        led_on = blink_state;
    } else if (ESPNOW_L2_IS_HUB) {
        led_on = s_pairing_required ? any_authorized_remotes : true;
    } else if (ESPNOW_L2_IS_STAR_REMOTE) {
        led_on = s_pairing_required ? paired : peer_known;
    } else {
        led_on = false;
    }
    const int active_level = CONFIG_ESPNOW_L2_PAIR_LED_ACTIVE_LOW ? 0 : 1;
    const int inactive_level = CONFIG_ESPNOW_L2_PAIR_LED_ACTIVE_LOW ? 1 : 0;
    gpio_set_level(CONFIG_ESPNOW_L2_PAIR_LED_GPIO,
                   led_on ? active_level : inactive_level);
#endif
}

static void send_done_callback(const esp_now_send_info_t *tx_info,
                               esp_now_send_status_t status)
{
    (void)tx_info;
    s_send_status = status;
    xSemaphoreGive(s_send_done);
}

#if ESPNOW_L2_IS_MESH
static bool mesh_frame_seen(const uint8_t origin[ESP_NOW_ETH_ALEN],
                            uint16_t sequence)
{
    const TickType_t now = xTaskGetTickCount();
    bool duplicate = false;
    portENTER_CRITICAL(&s_mesh_seen_lock);
    for (size_t i = 0; i < ESPNOW_L2_MESH_SEEN_COUNT; i++) {
        espnow_l2_mesh_seen_t *entry = &s_mesh_seen[i];
        if (entry->active &&
            now - entry->seen_at <= pdMS_TO_TICKS(ESPNOW_L2_MESH_SEEN_TIMEOUT_MS) &&
            entry->sequence == sequence &&
            memcmp(entry->origin, origin, ESP_NOW_ETH_ALEN) == 0) {
            duplicate = true;
            break;
        }
    }
    if (!duplicate) {
        espnow_l2_mesh_seen_t *entry =
            &s_mesh_seen[s_mesh_seen_next++ % ESPNOW_L2_MESH_SEEN_COUNT];
        entry->active = true;
        memcpy(entry->origin, origin, ESP_NOW_ETH_ALEN);
        entry->sequence = sequence;
        entry->seen_at = now;
    }
    portEXIT_CRITICAL(&s_mesh_seen_lock);
    return duplicate;
}

static uint16_t outgoing_payload_length(const espnow_l2_packet_t *packet)
{
    return packet->length + (packet->mesh_relay ? 0 : ESPNOW_L2_MESH_HEADER_LEN);
}

static void copy_outgoing_payload(const espnow_l2_packet_t *packet,
                                  uint16_t offset,
                                  uint16_t length,
                                  uint8_t *destination)
{
    if (packet->mesh_relay) {
        memcpy(destination, packet->buffer + offset, length);
        return;
    }

    uint8_t header[ESPNOW_L2_MESH_HEADER_LEN];
    memcpy(header, s_local_mac, ESP_NOW_ETH_ALEN);
    write_be16(header + ESP_NOW_ETH_ALEN, packet->mesh_sequence);
    header[ESPNOW_L2_MESH_HEADER_LEN - 1] = 1;
    const uint16_t header_remaining =
        offset < ESPNOW_L2_MESH_HEADER_LEN
            ? ESPNOW_L2_MESH_HEADER_LEN - offset
            : 0;
    const uint16_t header_copy = length < header_remaining ? length : header_remaining;
    if (header_copy > 0) {
        memcpy(destination, header + offset, header_copy);
    }
    if (header_copy < length) {
        const uint16_t frame_offset =
            offset + header_copy > ESPNOW_L2_MESH_HEADER_LEN
                ? offset + header_copy - ESPNOW_L2_MESH_HEADER_LEN
                : 0;
        memcpy(destination + header_copy, packet->buffer + frame_offset,
               length - header_copy);
    }
}
#else
static uint16_t outgoing_payload_length(const espnow_l2_packet_t *packet)
{
    return packet->length;
}

static void copy_outgoing_payload(const espnow_l2_packet_t *packet,
                                  uint16_t offset,
                                  uint16_t length,
                                  uint8_t *destination)
{
    memcpy(destination, packet->buffer + offset, length);
}
#endif

static bool send_fragment_to_peer(const uint8_t peer_mac[ESP_NOW_ETH_ALEN],
                                 const uint8_t *data,
                                 size_t length)
{
    if (!esp_now_is_peer_exist(peer_mac)) {
        esp_now_peer_info_t peer = { 0 };
        memcpy(peer.peer_addr, peer_mac, sizeof(peer.peer_addr));
#if ESPNOW_L2_IS_MESH
        peer.channel = 0;
#else
        peer.channel = CONFIG_ESPNOW_L2_CHANNEL;
#endif
        peer.ifidx = WIFI_IF_STA;
        esp_err_t err = esp_now_add_peer(&peer);
        if (err != ESP_OK && err != ESP_ERR_ESPNOW_EXIST) {
            ESP_LOGW(TAG, "Could not add ESP-NOW peer: %s", esp_err_to_name(err));
            return false;
        }
    }

    const bool broadcast = peer_mac[0] == 0xff && peer_mac[1] == 0xff &&
                           peer_mac[2] == 0xff && peer_mac[3] == 0xff &&
                           peer_mac[4] == 0xff && peer_mac[5] == 0xff;
    for (int attempt = 0; attempt < ESPNOW_L2_TX_RETRIES; attempt++) {
        xSemaphoreTake(s_send_done, 0);
        esp_err_t err = esp_now_send(peer_mac, data, length);
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "ESP-NOW send request failed: %s", esp_err_to_name(err));
            vTaskDelay(pdMS_TO_TICKS(10 * (attempt + 1)));
            continue;
        }

        if (xSemaphoreTake(s_send_done, pdMS_TO_TICKS(ESPNOW_L2_TX_TIMEOUT_MS)) == pdTRUE) {
            if (s_send_status == ESP_NOW_SEND_SUCCESS || broadcast) {
                return true;
            }
        }
        vTaskDelay(pdMS_TO_TICKS(10 * (attempt + 1)));
    }
    return false;
}

static bool send_fragment(const uint8_t *data, size_t length)
{
    uint8_t peer_mac[ESP_NOW_ETH_ALEN];
    if (ESPNOW_L2_IS_HUB) {
        memcpy(peer_mac, s_tx_mac, sizeof(peer_mac));
#if ESPNOW_L2_IS_STAR_REMOTE && ESPNOW_L2_IS_MESH
    } else if (ESPNOW_L2_IS_STAR_REMOTE) {
        memset(peer_mac, 0xff, sizeof(peer_mac));
#endif
    } else if (ESPNOW_L2_IS_STAR_REMOTE) {
        if (!copy_peer_mac(peer_mac)) {
            return false;
        }
    } else {
        memcpy(peer_mac, s_tx_mac, sizeof(peer_mac));
    }
    return send_fragment_to_peer(peer_mac, data, length);
}

static void send_hub_beacon(void)
{
#if ESPNOW_L2_IS_MESH
    uint8_t beacon[ESPNOW_L2_MESH_BEACON_LEN] = { 0 };
#else
    uint8_t beacon[ESPNOW_L2_HEADER_LEN] = { 0 };
#endif
    beacon[0] = 'E';
    beacon[1] = 'L';
    beacon[2] = 1;
#if ESPNOW_L2_IS_HUB
#if ESPNOW_L2_IS_MESH
    if (mesh_is_local_coordinator()) {
        beacon[3] = (pairing_window_is_open() ? 1U : 0U) |
                    (pairing_is_required() ? 2U : 0U) |
                    (data_encryption_is_required() ? 4U : 0U);
    } else {
        portENTER_CRITICAL(&s_peer_lock);
        beacon[3] = (s_hub_pairing_open ? 1U : 0U) |
                    (s_pairing_required ? 2U : 0U) |
                    (s_data_encryption_required ? 4U : 0U);
        portEXIT_CRITICAL(&s_peer_lock);
    }
#else
    beacon[3] = (pairing_window_is_open() ? 1U : 0U) |
                (pairing_is_required() ? 2U : 0U) |
                (data_encryption_is_required() ? 4U : 0U);
#endif
#else
    portENTER_CRITICAL(&s_peer_lock);
    beacon[3] = (s_hub_pairing_open ? 1U : 0U) |
                (s_pairing_required ? 2U : 0U) |
                (s_data_encryption_required ? 4U : 0U);
    portEXIT_CRITICAL(&s_peer_lock);
#endif
#if ESPNOW_L2_IS_MESH
    const TickType_t now = xTaskGetTickCount();
    portENTER_CRITICAL(&s_mesh_lock);
    if (ESPNOW_L2_IS_HUB && s_ethernet_up) {
        memcpy(beacon + ESPNOW_L2_HEADER_LEN, s_local_mac, ESP_NOW_ETH_ALEN);
    } else {
        memcpy(beacon + ESPNOW_L2_HEADER_LEN, s_mesh_root_mac,
               ESP_NOW_ETH_ALEN);
    }
    memcpy(beacon + ESPNOW_L2_HEADER_LEN + ESP_NOW_ETH_ALEN,
           s_mesh_orchestrator_mac, ESP_NOW_ETH_ALEN);
    memcpy(beacon + ESPNOW_L2_HEADER_LEN + 2 * ESP_NOW_ETH_ALEN,
           s_mesh_parent_mac, ESP_NOW_ETH_ALEN);
    beacon[28] = ESPNOW_L2_IS_HUB &&
                         s_ethernet_up &&
                         memcmp(s_mesh_orchestrator_mac, s_local_mac,
                                ESP_NOW_ETH_ALEN) == 0
                     ? 0
                     : s_mesh_layer;
    const uint8_t channel_target = s_mesh_channel_switch_target;
    const TickType_t channel_switch_at = s_mesh_channel_switch_at;
    const uint32_t coordinator_age = mesh_current_coordinator_age(now);
    portEXIT_CRITICAL(&s_mesh_lock);
    beacon[29] = mesh_child_count(now);
    beacon[30] = (ESPNOW_L2_IS_HUB && s_ethernet_up) ? 1U : 0U;
    write_be32(beacon + 31, (uint32_t)(esp_timer_get_time() / 1000000));
    write_be32(beacon + 35, coordinator_age);
    beacon[39] = channel_target;
    if (channel_target != 0 &&
        (int32_t)(channel_switch_at - now) > 0) {
        const TickType_t remaining = channel_switch_at - now;
        const uint32_t countdown =
            (remaining + pdMS_TO_TICKS(ESPNOW_L2_MESH_BEACON_INTERVAL_MS) - 1U) /
            pdMS_TO_TICKS(ESPNOW_L2_MESH_BEACON_INTERVAL_MS);
        beacon[40] = countdown > UINT8_MAX ? UINT8_MAX : (uint8_t)countdown;
    }
    beacon[41] = mesh_coordinator_lease_remaining(now);
#endif
    beacon[9] = ESPNOW_L2_HUB_BEACON;
    if (!send_fragment(beacon, sizeof(beacon))) {
        ESP_LOGD(TAG, "ESP-NOW hub beacon send failed");
    }
}

static void send_pair_request(void)
{
    uint8_t request[ESPNOW_L2_HEADER_LEN] = { 0 };
    request[0] = 'E';
    request[1] = 'L';
    request[2] = 1;
    request[9] = ESPNOW_L2_PAIR_REQUEST;
    if (!send_fragment(request, sizeof(request))) {
        ESP_LOGD(TAG, "ESP-NOW pair request send failed");
    }
}

static void send_pair_accept(const uint8_t destination[ESP_NOW_ETH_ALEN])
{
    uint8_t response[ESPNOW_L2_HEADER_LEN] = { 0 };
    response[0] = 'E';
    response[1] = 'L';
    response[2] = 1;
    memcpy(response + 3, destination, ESP_NOW_ETH_ALEN);
    response[9] = ESPNOW_L2_PAIR_ACCEPT;
    if (!send_fragment(response, sizeof(response))) {
        ESP_LOGW(TAG, "ESP-NOW pair accept send failed");
    }
}

static void send_key_hello(const uint8_t destination[ESP_NOW_ETH_ALEN])
{
    if (s_public_key[0] == '\0') {
        return;
    }
    uint8_t hello[ESPNOW_L2_HEADER_LEN + ESP_WIREGUARD_KEY_B64_SIZE - 1] = { 0 };
    hello[0] = 'E';
    hello[1] = 'L';
    hello[2] = 1;
    hello[9] = ESPNOW_L2_KEY_HELLO;
    memcpy(hello + ESPNOW_L2_HEADER_LEN, s_public_key,
           ESP_WIREGUARD_KEY_B64_SIZE - 1);
    if (!send_fragment_to_peer(destination, hello, sizeof(hello))) {
        ESP_LOGD(TAG, "ESP-NOW key hello send failed");
    }
}

static void send_key_hellos(void)
{
#if ESPNOW_L2_IS_HUB
    uint8_t remotes[ESPNOW_L2_MAX_REMOTES][ESP_NOW_ETH_ALEN];
    size_t count;
    portENTER_CRITICAL(&s_peer_lock);
    count = s_allowed_remote_count;
    memcpy(remotes, s_allowed_remotes, count * ESP_NOW_ETH_ALEN);
    portEXIT_CRITICAL(&s_peer_lock);
    for (size_t i = 0; i < count; i++) {
        send_key_hello(remotes[i]);
    }
#else
#if ESPNOW_L2_IS_STAR_REMOTE && ESPNOW_L2_IS_MESH
    uint8_t broadcast[ESP_NOW_ETH_ALEN];
    memset(broadcast, 0xff, sizeof(broadcast));
    send_key_hello(broadcast);
#else
    uint8_t peer[ESP_NOW_ETH_ALEN];
    if (copy_peer_mac(peer)) {
        send_key_hello(peer);
    }
#endif
#endif
}

static bool send_encrypted_frame_to_peer(const uint8_t destination[ESP_NOW_ETH_ALEN],
                                         const espnow_l2_packet_t *packet,
                                         uint8_t encoded[ESP_NOW_MAX_DATA_LEN_V2])
{
    const uint16_t sequence = s_tx_sequence++;
    const uint16_t wire_length = outgoing_payload_length(packet);
    const uint8_t fragments =
        (uint8_t)((wire_length + ESPNOW_L2_ENCRYPTED_CHUNK_LEN - 1) /
                  ESPNOW_L2_ENCRYPTED_CHUNK_LEN);
    for (uint8_t fragment = 0; fragment < fragments; fragment++) {
        const uint16_t offset = fragment * ESPNOW_L2_ENCRYPTED_CHUNK_LEN;
        const uint16_t remaining = wire_length - offset;
        const uint16_t chunk = remaining > ESPNOW_L2_ENCRYPTED_CHUNK_LEN
                                   ? ESPNOW_L2_ENCRYPTED_CHUNK_LEN
                                   : remaining;
        uint8_t key[32];
        uint8_t plaintext[ESPNOW_L2_ENCRYPTED_CHUNK_LEN];
        uint64_t nonce;
        if (!copy_security_tx_key(destination, key, &nonce)) {
            ESP_LOGD(TAG, "No encrypted ESP-NOW session for peer");
            return false;
        }

        encoded[0] = 'E';
        encoded[1] = 'L';
        encoded[2] = 1;
        write_be16(encoded + 3, sequence);
        write_be16(encoded + 5, wire_length);
        encoded[7] = fragment;
        encoded[8] = fragments;
        encoded[9] = ESPNOW_L2_ENCRYPTED_FRAME;
        write_le64(encoded + ESPNOW_L2_HEADER_LEN, nonce);
        copy_outgoing_payload(packet, offset, chunk, plaintext);
        esp_err_t err = esp_wireguard_link_encrypt(
            key, nonce, encoded, ESPNOW_L2_ENCRYPTED_HEADER_LEN,
            plaintext, chunk,
            encoded + ESPNOW_L2_ENCRYPTED_HEADER_LEN);
        memset(plaintext, 0, sizeof(plaintext));
        memset(key, 0, sizeof(key));
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "Could not encrypt ESP-NOW Ethernet frame: %s",
                     esp_err_to_name(err));
            return false;
        }
        if (!send_fragment_to_peer(destination, encoded,
                                   ESPNOW_L2_ENCRYPTED_HEADER_LEN + chunk + 16)) {
            return false;
        }
    }
    return true;
}

static bool send_encrypted_frame(const espnow_l2_packet_t *packet,
                                 uint8_t encoded[ESP_NOW_MAX_DATA_LEN_V2])
{
    uint8_t destinations[ESPNOW_L2_MAX_REMOTES][ESP_NOW_ETH_ALEN];
    size_t count = 0;
#if ESPNOW_L2_IS_MESH
    count = mesh_select_frame_destinations(packet, destinations);
#else
    portENTER_CRITICAL(&s_security_lock);
    for (size_t i = 0; i < ESPNOW_L2_MAX_REMOTES; i++) {
        const espnow_l2_security_peer_t *peer = &s_security_peers[i];
        if (peer->active && peer->keys_ready) {
            memcpy(destinations[count++], peer->mac, ESP_NOW_ETH_ALEN);
        }
    }
    portEXIT_CRITICAL(&s_security_lock);
#endif

    bool sent = count == 0;
    for (size_t i = 0; i < count; i++) {
        if (send_encrypted_frame_to_peer(destinations[i], packet, encoded)) {
            sent = true;
        }
    }
    return sent;
}

static void ethernet_to_espnow_task(void *arg)
{
    (void)arg;
    espnow_l2_packet_t packet;
    uint8_t encoded[ESP_NOW_MAX_DATA_LEN_V2];
    TickType_t next_beacon = xTaskGetTickCount();
    TickType_t next_pair_request = xTaskGetTickCount();
#if ESPNOW_L2_IS_MESH
    TickType_t next_mesh_maintenance = xTaskGetTickCount();
#endif

    while (true) {
        update_pairing_io();
        persist_pairing_state();
        refresh_hub_pairing_policy();
        const TickType_t now = xTaskGetTickCount();
#if ESPNOW_L2_IS_MESH
        if ((int32_t)(now - next_mesh_maintenance) >= 0) {
            mesh_prune_neighbors(now);
            mesh_select_parent(now);
            mesh_service_channel(now);
            next_mesh_maintenance =
                xTaskGetTickCount() +
                pdMS_TO_TICKS(ESPNOW_L2_MESH_BEACON_INTERVAL_MS);
        }
#endif
        if (ESPNOW_L2_IS_HUB ||
            (ESPNOW_L2_IS_MESH && ESPNOW_L2_IS_STAR_REMOTE)) {
            if ((int32_t)(now - next_beacon) >= 0) {
                send_hub_beacon();
                next_beacon = xTaskGetTickCount() +
                              pdMS_TO_TICKS(ESPNOW_L2_BEACON_INTERVAL_MS);
            }
        }
        if ((int32_t)(now - s_next_key_hello) >= 0) {
            send_key_hellos();
            s_next_key_hello = xTaskGetTickCount() + pdMS_TO_TICKS(1000);
        }
#if ESPNOW_L2_IS_STAR_REMOTE
        if (!remote_is_paired() &&
            ((pairing_is_required()) ||
             (pairing_window_is_open() && hub_pairing_is_open())) &&
            (int32_t)(now - next_pair_request) >= 0) {
            send_pair_request();
            next_pair_request = xTaskGetTickCount() +
                                pdMS_TO_TICKS(ESPNOW_L2_PAIR_REQUEST_INTERVAL_MS);
        }
#endif
        if (s_control_queue != NULL) {
            espnow_l2_control_t control;
            if (xQueueReceive(s_control_queue, &control, 0) == pdTRUE) {
                send_pair_accept(control.destination);
            }
        }

        if (xQueueReceive(s_tx_queue, &packet, pdMS_TO_TICKS(50)) != pdTRUE) {
            continue;
        }

#if ESPNOW_L2_IS_STAR_REMOTE
#if !ESPNOW_L2_IS_MESH
        {
            uint8_t peer_mac[ESP_NOW_ETH_ALEN];
            if (!copy_peer_mac(peer_mac)) {
                ESP_LOGW(TAG, "No ESP-NOW hub discovered; dropping Ethernet frame");
                free(packet.buffer);
                continue;
            }
        }
#endif
        if (pairing_is_required() && !remote_is_paired()) {
            free(packet.buffer);
            continue;
        }
#endif

#if ESPNOW_L2_IS_MESH
        if (!packet.mesh_relay) {
            packet.mesh_sequence = s_mesh_sequence++;
            (void)mesh_frame_seen(s_local_mac, packet.mesh_sequence);
        }
#endif

        if (data_encryption_is_required()) {
            if (!send_encrypted_frame(&packet, encoded)) {
                ESP_LOGW(TAG, "Encrypted ESP-NOW frame has no ready peer or send failed");
            }
            free(packet.buffer);
            continue;
        }

        const uint16_t sequence = s_tx_sequence++;
        const uint16_t wire_length = outgoing_payload_length(&packet);
        const uint8_t fragments =
            (uint8_t)((wire_length + ESPNOW_L2_CHUNK_LEN - 1) / ESPNOW_L2_CHUNK_LEN);
        bool sent = true;
        for (uint8_t fragment = 0; fragment < fragments; fragment++) {
            const uint16_t offset = fragment * ESPNOW_L2_CHUNK_LEN;
            const uint16_t remaining = wire_length - offset;
            const uint16_t chunk = remaining > ESPNOW_L2_CHUNK_LEN
                                       ? ESPNOW_L2_CHUNK_LEN
                                       : remaining;
            encoded[0] = 'E';
            encoded[1] = 'L';
            encoded[2] = 1;
            write_be16(encoded + 3, sequence);
            write_be16(encoded + 5, wire_length);
            encoded[7] = fragment;
            encoded[8] = fragments;
            encoded[9] = ESPNOW_L2_FRAME;
            copy_outgoing_payload(&packet, offset, chunk,
                                  encoded + ESPNOW_L2_HEADER_LEN);

#if ESPNOW_L2_IS_MESH
            if (!mesh_send_frame_fragment(&packet, encoded,
                                          ESPNOW_L2_HEADER_LEN + chunk)) {
#else
            if (!send_fragment(encoded, ESPNOW_L2_HEADER_LEN + chunk)) {
#endif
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
                                               bool encrypted,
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
            context->fragment_count == fragment_count &&
            context->encrypted == encrypted) {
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
    available->encrypted = encrypted;
    return available;
}

static bool accept_data_source(const uint8_t source[ESP_NOW_ETH_ALEN])
{
#if ESPNOW_L2_IS_HUB
    if (pairing_is_required()) {
        return remote_is_authorized(source);
    }
    return authorize_remote(source);
#elif ESPNOW_L2_IS_STAR_REMOTE
#if ESPNOW_L2_IS_MESH
    return !pairing_is_required() || remote_is_paired();
#else
    uint8_t peer[ESP_NOW_ETH_ALEN];
    bool known = copy_peer_mac(peer);
    if (!known && s_broadcast_peer) {
        if (!learn_star_hub(source)) {
            return false;
        }
        known = copy_peer_mac(peer);
    }
    if (!known || memcmp(source, peer, ESP_NOW_ETH_ALEN) != 0) {
        return false;
    }
    return !pairing_is_required() || remote_is_paired();
#endif
#else
    return s_broadcast_peer || memcmp(source, s_peer_mac, ESP_NOW_ETH_ALEN) == 0;
#endif
}

static espnow_l2_security_peer_t *security_peer_locked(
    const uint8_t mac[ESP_NOW_ETH_ALEN],
    bool create)
{
    espnow_l2_security_peer_t *available = NULL;
    for (size_t i = 0; i < ESPNOW_L2_MAX_REMOTES; i++) {
        espnow_l2_security_peer_t *peer = &s_security_peers[i];
        if (peer->active && memcmp(peer->mac, mac, ESP_NOW_ETH_ALEN) == 0) {
            return peer;
        }
        if (!peer->active && available == NULL) {
            available = peer;
        }
    }
    if (create && available != NULL) {
        memset(available, 0, sizeof(*available));
        available->active = true;
        memcpy(available->mac, mac, ESP_NOW_ETH_ALEN);
        return available;
    }
    return NULL;
}

static bool remember_security_peer(const uint8_t mac[ESP_NOW_ETH_ALEN],
                                   const char *public_key)
{
    if (!accept_data_source(mac) || public_key == NULL ||
        strlen(public_key) != ESP_WIREGUARD_KEY_B64_SIZE - 1) {
        return false;
    }

    if (!esp_now_is_peer_exist(mac)) {
        esp_now_peer_info_t peer = { 0 };
        memcpy(peer.peer_addr, mac, ESP_NOW_ETH_ALEN);
#if ESPNOW_L2_IS_MESH
        peer.channel = 0;
#else
        peer.channel = CONFIG_ESPNOW_L2_CHANNEL;
#endif
        peer.ifidx = WIFI_IF_STA;
        esp_err_t err = esp_now_add_peer(&peer);
        if (err != ESP_OK && err != ESP_ERR_ESPNOW_EXIST) {
            ESP_LOGW(TAG, "Could not add ESP-NOW data peer: %s", esp_err_to_name(err));
            return false;
        }
    }

    portENTER_CRITICAL(&s_security_lock);
    espnow_l2_security_peer_t *existing = security_peer_locked(mac, false);
    const bool unchanged = existing != NULL && existing->keys_ready &&
                           strcmp(existing->public_key, public_key) == 0;
    portEXIT_CRITICAL(&s_security_lock);
    if (unchanged) {
        return true;
    }

    uint8_t tx_key[32];
    uint8_t rx_key[32];
    esp_err_t err = esp_wireguard_derive_link_keys(s_private_key, public_key,
                                                   s_local_mac, mac,
                                                   tx_key, rx_key);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "Could not derive ESP-NOW data keys: %s", esp_err_to_name(err));
        return false;
    }

    portENTER_CRITICAL(&s_security_lock);
    espnow_l2_security_peer_t *peer = security_peer_locked(mac, true);
    if (peer != NULL) {
        memcpy(peer->public_key, public_key, ESP_WIREGUARD_KEY_B64_SIZE);
        memcpy(peer->tx_key, tx_key, sizeof(peer->tx_key));
        memcpy(peer->rx_key, rx_key, sizeof(peer->rx_key));
        peer->tx_counter = 0;
        peer->rx_highest = 0;
        peer->rx_bitmap = 0;
        peer->keys_ready = true;
    }
    portEXIT_CRITICAL(&s_security_lock);
    memset(tx_key, 0, sizeof(tx_key));
    memset(rx_key, 0, sizeof(rx_key));
    return peer != NULL;
}

static bool copy_security_tx_key(const uint8_t mac[ESP_NOW_ETH_ALEN],
                                 uint8_t key[32],
                                 uint64_t *nonce)
{
    bool ready = false;
    portENTER_CRITICAL(&s_security_lock);
    espnow_l2_security_peer_t *peer = security_peer_locked(mac, false);
    if (peer != NULL && peer->keys_ready && peer->tx_counter != UINT64_MAX) {
        memcpy(key, peer->tx_key, sizeof(peer->tx_key));
        *nonce = peer->tx_counter++;
        ready = true;
    }
    portEXIT_CRITICAL(&s_security_lock);
    return ready;
}

static bool copy_security_rx_key(const uint8_t mac[ESP_NOW_ETH_ALEN], uint8_t key[32])
{
    bool ready = false;
    portENTER_CRITICAL(&s_security_lock);
    espnow_l2_security_peer_t *peer = security_peer_locked(mac, false);
    if (peer != NULL && peer->keys_ready) {
        memcpy(key, peer->rx_key, sizeof(peer->rx_key));
        ready = true;
    }
    portEXIT_CRITICAL(&s_security_lock);
    return ready;
}

static bool accept_security_nonce(const uint8_t mac[ESP_NOW_ETH_ALEN], uint64_t nonce)
{
    bool accepted = false;
    portENTER_CRITICAL(&s_security_lock);
    espnow_l2_security_peer_t *peer = security_peer_locked(mac, false);
    if (peer != NULL && peer->keys_ready) {
        if (peer->rx_bitmap == 0) {
            peer->rx_highest = nonce;
            peer->rx_bitmap = 1;
            accepted = true;
        } else if (nonce > peer->rx_highest) {
            const uint64_t shift = nonce - peer->rx_highest;
            peer->rx_bitmap = shift >= 64 ? 1 : (peer->rx_bitmap << shift) | 1;
            peer->rx_highest = nonce;
            accepted = true;
        } else {
            const uint64_t delta = peer->rx_highest - nonce;
            if (delta < 64 && (peer->rx_bitmap & (1ULL << delta)) == 0) {
                peer->rx_bitmap |= 1ULL << delta;
                accepted = true;
            }
        }
    }
    portEXIT_CRITICAL(&s_security_lock);
    return accepted;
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
#if ESPNOW_L2_IS_MESH
        if (data_length == ESPNOW_L2_MESH_BEACON_LEN) {
            mesh_receive_beacon(info, data);
            if (mesh_accept_policy_from_peer(info->src_addr)) {
                portENTER_CRITICAL(&s_peer_lock);
                s_hub_pairing_open = (data[3] & 1U) != 0;
                s_pairing_required = (data[3] & 2U) != 0;
                s_data_encryption_required = (data[3] & 4U) != 0;
                s_hub_pairing_last_seen = xTaskGetTickCount();
                portEXIT_CRITICAL(&s_peer_lock);
            }
        }
#elif ESPNOW_L2_IS_STAR_REMOTE
        if (data_length == ESPNOW_L2_HEADER_LEN) {
            uint8_t peer[ESP_NOW_ETH_ALEN];
            bool known = copy_peer_mac(peer);
            if (!known && s_broadcast_peer) {
                learn_star_hub(info->src_addr);
                known = copy_peer_mac(peer);
            }
            if (known && memcmp(info->src_addr, peer, ESP_NOW_ETH_ALEN) == 0) {
                portENTER_CRITICAL(&s_peer_lock);
                s_hub_pairing_open = (data[3] & 1U) != 0;
                s_pairing_required = (data[3] & 2U) != 0;
                s_data_encryption_required = (data[3] & 4U) != 0;
                s_hub_pairing_last_seen = xTaskGetTickCount();
                portEXIT_CRITICAL(&s_peer_lock);
            }
        }
#endif
        return;
    }
    if (data[9] == ESPNOW_L2_KEY_HELLO) {
        if (data_length == ESPNOW_L2_HEADER_LEN + ESP_WIREGUARD_KEY_B64_SIZE - 1) {
            char peer_public_key[ESP_WIREGUARD_KEY_B64_SIZE];
            memcpy(peer_public_key, data + ESPNOW_L2_HEADER_LEN,
                   ESP_WIREGUARD_KEY_B64_SIZE - 1);
            peer_public_key[ESP_WIREGUARD_KEY_B64_SIZE - 1] = '\0';
            remember_security_peer(info->src_addr, peer_public_key);
            memset(peer_public_key, 0, sizeof(peer_public_key));
        }
        return;
    }
    if (data[9] == ESPNOW_L2_PAIR_REQUEST) {
#if ESPNOW_L2_IS_HUB
        if (data_length == ESPNOW_L2_HEADER_LEN &&
            authorize_remote(info->src_addr) && s_control_queue != NULL) {
            espnow_l2_control_t control;
            memcpy(control.destination, info->src_addr, sizeof(control.destination));
            if (xQueueSend(s_control_queue, &control, 0) != pdTRUE) {
                ESP_LOGW(TAG, "Pairing response queue full");
            }
        }
#endif
        return;
    }
    if (data[9] == ESPNOW_L2_PAIR_ACCEPT) {
#if ESPNOW_L2_IS_STAR_REMOTE
        if (data_length == ESPNOW_L2_HEADER_LEN &&
            memcmp(data + 3, s_local_mac, ESP_NOW_ETH_ALEN) == 0) {
            mark_remote_paired(info->src_addr);
        }
#endif
        return;
    }
    const bool encrypted = data[9] == ESPNOW_L2_ENCRYPTED_FRAME;
    if (data[9] != ESPNOW_L2_FRAME && !encrypted) {
        return;
    }
    if (!encrypted && data_encryption_is_required()) {
        return;
    }

    const uint16_t sequence = read_be16(data + 3);
    const uint16_t frame_length = read_be16(data + 5);
    const uint8_t fragment = data[7];
    const uint8_t fragment_count = data[8];
    const uint16_t chunk_size =
        encrypted ? ESPNOW_L2_ENCRYPTED_CHUNK_LEN : ESPNOW_L2_CHUNK_LEN;
    const uint16_t header_length =
        encrypted ? ESPNOW_L2_ENCRYPTED_HEADER_LEN : ESPNOW_L2_HEADER_LEN;
    const uint16_t max_wire_length =
        ESPNOW_L2_IS_MESH ? ESPNOW_L2_MAX_WIRE_LEN : ESPNOW_L2_MAX_FRAME_LEN;
    if (frame_length < 14 || frame_length > max_wire_length ||
        fragment_count == 0 ||
        fragment_count != (frame_length + chunk_size - 1) / chunk_size ||
        fragment >= fragment_count) {
        return;
    }

    const uint16_t offset = fragment * chunk_size;
    const uint16_t expected_length =
        frame_length - offset > chunk_size
            ? chunk_size
            : frame_length - offset;
    const uint16_t expected_packet_length =
        header_length + expected_length + (encrypted ? 16 : 0);
    if (data_length != expected_packet_length) {
        return;
    }
    if (!accept_data_source(info->src_addr)) {
        return;
    }

    uint8_t decrypted[ESPNOW_L2_ENCRYPTED_CHUNK_LEN];
    const uint8_t *fragment_data = data + ESPNOW_L2_HEADER_LEN;
    if (encrypted) {
        uint8_t rx_key[32];
        const uint64_t nonce = read_le64(data + ESPNOW_L2_HEADER_LEN);
        if (!copy_security_rx_key(info->src_addr, rx_key)) {
            memset(decrypted, 0, sizeof(decrypted));
            return;
        }
        esp_err_t decrypt_err = esp_wireguard_link_decrypt(
            rx_key, nonce, data, header_length,
            data + header_length, expected_length + 16, decrypted);
        memset(rx_key, 0, sizeof(rx_key));
        if (decrypt_err != ESP_OK || !accept_security_nonce(info->src_addr, nonce)) {
            memset(decrypted, 0, sizeof(decrypted));
            return;
        }
        fragment_data = decrypted;
    }

    const TickType_t now = xTaskGetTickCount();
    espnow_l2_rx_context_t *context =
        find_rx_context(info->src_addr, sequence, frame_length,
                        fragment_count, fragment, encrypted, now);
    if (context == NULL) {
        memset(decrypted, 0, sizeof(decrypted));
        return;
    }

    const uint8_t fragment_bit = (uint8_t)(1U << fragment);
    if (context->fragments_received & fragment_bit) {
        if (memcmp(context->buffer + offset, fragment_data,
                   expected_length) != 0) {
            context->active = false;
        } else {
            context->last_fragment = now;
        }
        memset(decrypted, 0, sizeof(decrypted));
        return;
    }
    memcpy(context->buffer + offset, fragment_data, expected_length);
    memset(decrypted, 0, sizeof(decrypted));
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
#if ESPNOW_L2_IS_MESH
    if (context->frame_length < ESPNOW_L2_MESH_HEADER_LEN + 14) {
        free(frame);
        context->active = false;
        return;
    }
    const uint8_t *origin = frame;
    const uint16_t origin_sequence =
        read_be16(frame + ESP_NOW_ETH_ALEN);
    const uint8_t hops = frame[ESPNOW_L2_MESH_HEADER_LEN - 1];
    if (hops == 0 || hops > ESPNOW_L2_MESH_MAX_HOPS ||
        mesh_frame_seen(origin, origin_sequence)) {
        free(frame);
        context->active = false;
        return;
    }

    const uint16_t ethernet_length =
        context->frame_length - ESPNOW_L2_MESH_HEADER_LEN;
    uint8_t *ethernet_frame = malloc(ethernet_length);
    if (ethernet_frame == NULL) {
        ESP_LOGW(TAG, "No memory for received mesh Ethernet frame");
        free(frame);
        context->active = false;
        return;
    }
    memcpy(ethernet_frame, frame + ESPNOW_L2_MESH_HEADER_LEN, ethernet_length);
    mesh_learn_route(ethernet_frame + 6, context->source);
    espnow_l2_packet_t ethernet_packet = {
        .buffer = ethernet_frame,
        .length = ethernet_length,
    };
    if (s_rx_queue == NULL ||
        xQueueSend(s_rx_queue, &ethernet_packet, 0) != pdTRUE) {
        ESP_LOGW(TAG, "ESP-NOW-to-Ethernet queue full; dropping mesh frame");
        free(ethernet_frame);
    }

    if (hops < ESPNOW_L2_MESH_MAX_HOPS && s_tx_queue != NULL) {
        frame[ESPNOW_L2_MESH_HEADER_LEN - 1] = hops + 1;
        espnow_l2_packet_t relay_packet = {
            .buffer = frame,
            .length = context->frame_length,
            .mesh_sequence = origin_sequence,
            .mesh_relay = true,
        };
        memcpy(relay_packet.mesh_ingress, context->source, ESP_NOW_ETH_ALEN);
        if (xQueueSend(s_tx_queue, &relay_packet, 0) == pdTRUE) {
            frame = NULL;
        } else {
            ESP_LOGW(TAG, "ESP-NOW mesh relay queue full; dropping frame");
        }
    }
    free(frame);
#else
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
#endif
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
#if ESPNOW_L2_IS_MESH
    static const uint8_t local_route[ESP_NOW_ETH_ALEN] = { 0 };
    mesh_learn_route(buffer + 6, local_route);
#endif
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
    esp_err_t err = initialize_pairing_io();
    if (err != ESP_OK) {
        return err;
    }
    err = load_pairing_state();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Could not load pairing state: %s", esp_err_to_name(err));
        return err;
    }
    err = validate_pairing_policy();
    if (err != ESP_OK) {
        return err;
    }
#if ESPNOW_L2_IS_HUB
    memcpy(s_tx_mac, s_peer_mac, sizeof(s_tx_mac));
    s_tx_broadcast_peer = true;
    s_peer_known = false;
#else
    memcpy(s_tx_mac, s_peer_mac, sizeof(s_tx_mac));
    s_tx_broadcast_peer = s_broadcast_peer && !ESPNOW_L2_IS_STAR_REMOTE;
    if (!s_peer_known) {
        s_peer_known = !s_broadcast_peer;
    }
#endif

    err = esp_wifi_set_channel(CONFIG_ESPNOW_L2_CHANNEL, WIFI_SECOND_CHAN_NONE);
    if (err != ESP_OK) {
        return err;
    }
    err = esp_wifi_get_mac(WIFI_IF_STA, s_local_mac);
    if (err != ESP_OK) {
        return err;
    }
    err = esp_wireguard_generate_private_key(s_private_key, sizeof(s_private_key));
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Could not create ephemeral ESP-NOW data key: %s",
                 esp_err_to_name(err));
        return err;
    }
    err = esp_wireguard_public_key(s_private_key, s_public_key, sizeof(s_public_key));
    if (err != ESP_OK) {
        memset(s_private_key, 0, sizeof(s_private_key));
        ESP_LOGE(TAG, "Could not derive ephemeral ESP-NOW public key: %s",
                 esp_err_to_name(err));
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
                          !(ESPNOW_L2_IS_STAR_REMOTE &&
                            s_broadcast_peer && !s_peer_known);
    if (add_peer) {
        if (ESPNOW_L2_IS_HUB) {
            memset(peer.peer_addr, 0xff, sizeof(peer.peer_addr));
        } else {
            memcpy(peer.peer_addr, s_peer_mac, sizeof(peer.peer_addr));
        }
#if ESPNOW_L2_IS_MESH
        peer.channel = 0;
#else
        peer.channel = CONFIG_ESPNOW_L2_CHANNEL;
#endif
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
    if (ESPNOW_L2_IS_HUB) {
        s_control_queue = xQueueCreate(ESPNOW_L2_CONTROL_QUEUE_LENGTH,
                                       sizeof(espnow_l2_control_t));
    }
    if (s_tx_queue == NULL || s_rx_queue == NULL || s_send_done == NULL ||
        (ESPNOW_L2_IS_HUB && s_control_queue == NULL)) {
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

    ESP_LOGI(TAG, "ESP-NOW v%lu Layer 2 tunnel on channel %d",
             (unsigned long)version, CONFIG_ESPNOW_L2_CHANNEL);
#if ESPNOW_L2_IS_HUB
#if ESPNOW_L2_IS_MESH
    ESP_LOGI(TAG, "Root Node role: accepting Mesh Nodes and forwarding LAN frames");
#else
    ESP_LOGI(TAG, "Hub role: accepting remote nodes and broadcasting Ethernet frames");
#endif
#elif ESPNOW_L2_IS_STAR_REMOTE
#if ESPNOW_L2_IS_MESH
    ESP_LOGI(TAG, "Mesh Node role: %s",
             s_broadcast_peer ? "discovering Root Node" : "using configured Root Node");
#else
    ESP_LOGI(TAG, "Star remote role: %s",
             s_broadcast_peer ? "waiting to discover hub" : "using configured hub peer");
#endif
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
    if (s_control_queue != NULL) {
        vQueueDelete(s_control_queue);
        s_control_queue = NULL;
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
    const bool was_up = s_ethernet_up;
    s_ethernet_up = up;
#if ESPNOW_L2_IS_MESH && ESPNOW_L2_IS_HUB
    if (up != was_up) {
        const TickType_t now = xTaskGetTickCount();
        portENTER_CRITICAL(&s_mesh_lock);
        if (up) {
            s_mesh_root_connected_at_us = esp_timer_get_time();
#if CONFIG_ESPNOW_L2_MESH_CHANNEL_HOP
            s_mesh_next_channel_switch = 0;
#endif
        } else if (memcmp(s_mesh_orchestrator_mac, s_local_mac,
                          ESP_NOW_ETH_ALEN) == 0) {
            memset(s_mesh_orchestrator_mac, 0, ESP_NOW_ETH_ALEN);
            memset(s_mesh_root_mac, 0, ESP_NOW_ETH_ALEN);
            s_mesh_coordinator_online_age = 0;
            s_mesh_coordinator_age_at_us = esp_timer_get_time();
            s_mesh_coordinator_lease_until = now;
            s_mesh_layer = UINT8_MAX;
        }
        portEXIT_CRITICAL(&s_mesh_lock);
    }
#endif
}
