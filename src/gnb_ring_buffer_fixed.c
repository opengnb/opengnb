/*
   Copyright (C) gnbdev

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; either version 3 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/

#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>
#include "gnb_ring_buffer_fixed.h"

/*
 * 定长环形缓冲区的掩码与块数设计说明：
 *
 * 1. 快速回绕机制（性能优化）：
 *    传统环形队列推进使用除法取模：next_idx = (idx + 1) % block_num，通常消耗 10~30 个 CPU 周期。
 *    若队列容量固定为 2 的整数次幂（2^k，如 16, 256, 4096），位与运算 (idx + 1) & block_num_mask
 *    在数学上与取模完全等价，只需 1 个 CPU 周期即可在到达末尾时瞬间自动归零回绕。
 *
 * 2. 块数与掩码关系（为什么 block_num = block_num_mask + 1）：
 *    - 2^k 容量对应的二进制掩码 block_num_mask 恰好是低位全 1（即 2^k - 1）；
 *    - 槽位有效下标范围为 0 ~ block_num_mask，因此物理内存所需分配的块数为 block_num_mask + 1；
 *    - 因需保留 1 个空槽位用于区分队列满与空，队列实际最大可存放数据量恰好等于 block_num_mask 个。
 *
 * 3. 白名单防御：
 *    若传入未在白名单中的非法掩码，统一归一化为默认值 0xFF（分配 256 块），
 *    确保底层物理内存分配与运行时掩码范围严格一致，防止越界读写。
 */
static unsigned short get_valid_block_num_mask(unsigned short block_num_mask) {
    switch (block_num_mask) {
        case 0xFFFF : //65535
        case 0x7FFF : //32767
        case 0x3FFF : //16383
        case 0x1FFF : //8191
        case 0xFFF  : //4095
        case 0x7FF  : //2047
        case 0x3FF  : //1023
        case 0x1FF  : //511
        case 0xFF   : //255
        case 0x7F   : //127
        case 0x3F   : //63
        case 0x1F   : //31
        case 0xF    : //15
        case 0x7    : //7
        case 0x3    : //3
            return block_num_mask;

        default:
            return 0xFF; // 非法输入时归一化为默认安全掩码（255，对应 256 个块）
    }
}

size_t gnb_ring_buffer_fixed_sum_size(size_t block_size, unsigned short block_num_mask) {
    unsigned short valid_mask = get_valid_block_num_mask(block_num_mask);
    size_t block_num = valid_mask + 1;
    size_t memory_size = sizeof(gnb_ring_buffer_fixed_t) + block_size * block_num;
    return memory_size;
}

gnb_ring_buffer_fixed_t* gnb_ring_buffer_fixed_init(void *memory, size_t block_size, unsigned short block_num_mask) {
    gnb_ring_buffer_fixed_t *gnb_ring_buffer_fixed = (gnb_ring_buffer_fixed_t*)memory;
    unsigned short valid_mask = get_valid_block_num_mask(block_num_mask);
    size_t block_num = valid_mask + 1;
    size_t memory_size = sizeof(gnb_ring_buffer_fixed_t) + block_size * block_num;
    memset(memory, 0, memory_size);
    gnb_ring_buffer_fixed->block_num_mask = valid_mask; // 严格存入归一化后的合法掩码
    gnb_ring_buffer_fixed->block_size = block_size;
    gnb_ring_buffer_fixed->memory_size = memory_size;
    return gnb_ring_buffer_fixed;
}

void* gnb_ring_buffer_fixed_push(gnb_ring_buffer_fixed_t *ring_buffer_fixed) {
    int tail_next_idx = (ring_buffer_fixed->tail_idx + 1) & ring_buffer_fixed->block_num_mask;
    if ( tail_next_idx == ring_buffer_fixed->head_idx ) {
        return  NULL;
    }
    void *buffer_header = ring_buffer_fixed->blocks + ring_buffer_fixed->block_size * ring_buffer_fixed->tail_idx;
    return buffer_header;
}

void gnb_ring_buffer_fixed_push_submit(gnb_ring_buffer_fixed_t *ring_buffer_fixed) {
    int tail_next_idx = (ring_buffer_fixed->tail_idx + 1) & ring_buffer_fixed->block_num_mask;
    // Release 单向写屏障：确保数据写毕才发布 tail_idx 对消费者可见
    // 在 x86 下编译为 0 条指令（零开销）；在 ARM64 下编译为轻量写栅栏 dmb ishst
    atomic_thread_fence(memory_order_release);
    ring_buffer_fixed->tail_idx = tail_next_idx;
}

void* gnb_ring_buffer_fixed_pop(gnb_ring_buffer_fixed_t *ring_buffer_fixed) {
    if ( ring_buffer_fixed->head_idx == ring_buffer_fixed->tail_idx ) {
        return NULL;
    }
    // Acquire 单向读屏障：确保读到新 tail 后才去读槽位数据
    atomic_thread_fence(memory_order_acquire);
    void *buffer_header = ring_buffer_fixed->blocks + ring_buffer_fixed->block_size * ring_buffer_fixed->head_idx;
    return buffer_header;
}

void gnb_ring_buffer_fixed_pop_submit(gnb_ring_buffer_fixed_t *ring_buffer_fixed) {
    int head_next_idx = (ring_buffer_fixed->head_idx + 1) & ring_buffer_fixed->block_num_mask;
    // Release 单向写屏障：确保槽位数据处理完毕才推进 head_idx 释放槽位
    atomic_thread_fence(memory_order_release);
    ring_buffer_fixed->head_idx = head_next_idx;
}
