#include "application.h"

#include "cmsis_os2.h"
#include "FreeRTOS.h"
#include "csp/csp4cmsis.h"

#include <cstdio>

using namespace csp;

class Generator : public CSProcessStatic<256> {
  Chanin<uint32_t> in;
  Chanout<uint32_t> out;
  uint32_t state;
  const char* processName;

  uint32_t random() {
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state;
  }

 public:
  Generator(Chanin<uint32_t> r, Chanout<uint32_t> w, uint32_t seed, const char* name)
      : in(r), out(w), state(seed), processName(name) {}

  const char* name() const override { return processName; }

  void run() override {
    uint32_t value = 0;
    while (true) {
      in >> value;
      osDelay(100 + random() % 401);
      out << value;
    }
  }
};

class Merger : public CSProcessStatic<512> {
  Chanout<uint32_t> toG1;
  Chanout<uint32_t> toG2;
  Chanin<uint32_t> fromG1;
  Chanin<uint32_t> fromG2;

 public:
  Merger(Chanout<uint32_t> w1, Chanout<uint32_t> w2, Chanin<uint32_t> r1, Chanin<uint32_t> r2)
      : toG1(w1), toG2(w2), fromG1(r1), fromG2(r2) {}

  const char* name() const override { return "Merger"; }

  void run() override {
    uint32_t n = 0, value = 0;
    Alternative alt(toG1 | n, toG2 | n, fromG1 | value, fromG2 | value);
    while (true) {
      int selected = alt.fairSelect();
      if (selected == 0) {
        printf("G1 <- %lu\r\n", n);
        ++n;
      } else if (selected == 1) {
        printf("G2 <- %lu\r\n", n);
        ++n;
      } else if (selected == 2) {
        printf("G1 -> %lu\r\n", value);
      } else if (selected == 3) {
        printf("G2 -> %lu\r\n", value);
      }
    }
  }
};

static constexpr osPriority_t MAIN_APP_PRIORITY = osPriorityBelowNormal;
static constexpr osPriority_t NETWORK_PRIORITY  = osPriorityLow;

alignas(8) static uint32_t mainAppStack[384];
static StaticTask_t mainAppControlBlock;

void MainApp_Task(void* argument) {
  (void)argument;
  osDelay(10);
  printf("\r\n--- Launching CSP Static Network (Zero-Heap) ---\r\n");

  static Channel<uint32_t> merger2Generator1;
  static Channel<uint32_t> merger2Generator2;
  static Channel<uint32_t> generator2Merger1;
  static Channel<uint32_t> generator2Merger2;

  static Generator generator1(merger2Generator1.reader(), generator2Merger1.writer(), 0x12345678u, "Generator1");
  static Generator generator2(merger2Generator2.reader(), generator2Merger2.writer(), 0x9E3779B9u, "Generator2");
  static Merger merger(merger2Generator1.writer(), merger2Generator2.writer(),
                       generator2Merger1.reader(), generator2Merger2.reader());

  Run(InParallel(merger, generator1, generator2), ExecutionMode::StaticNetwork, NETWORK_PRIORITY);
  osThreadExit();
}

void csp_app_main_init(void) {
  osThreadAttr_t attr = {};
  attr.name       = "MainApp";
  attr.stack_mem  = mainAppStack;
  attr.stack_size = sizeof(mainAppStack);
  attr.cb_mem     = &mainAppControlBlock;
  attr.cb_size    = sizeof(mainAppControlBlock);
  attr.priority   = MAIN_APP_PRIORITY;
  if (osThreadNew(MainApp_Task, NULL, &attr) == NULL) {
    printf("ERROR: MainApp_Task creation failed!\r\n");
  }
}
