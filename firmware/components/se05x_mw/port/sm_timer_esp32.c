// Plug & Trust timer port for FreeRTOS on ESP-IDF.
#include "sm_timer.h"

#include "esp_rom_sys.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

uint32_t sm_initSleep(void)
{
    return 0;
}

void sm_sleep(uint32_t msec)
{
    TickType_t ticks = pdMS_TO_TICKS(msec);
    vTaskDelay(ticks ? ticks : 1);
}

void sm_usleep(uint32_t microsec)
{
    if (microsec >= 10000) {
        sm_sleep((microsec + 999) / 1000);
    } else {
        esp_rom_delay_us(microsec);
    }
}
