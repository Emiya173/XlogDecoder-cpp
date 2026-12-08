#pragma once
#include <condition_variable>
#include <functional>
#include <future>
#include <mutex>
#include <queue>
#include <stdexcept>
#include <thread>
#include <utility>
#include <vector>

class ThreadPool {
public:
  explicit ThreadPool(size_t threads) {
    workers.reserve(threads);
    try {
      for (size_t i = 0; i < threads; ++i) {
        workers.emplace_back([this] {
          while (true) {
            std::move_only_function<void()> task;
            {
              std::unique_lock lock(queue_mutex);
              condition.wait(lock, [this] { return stop || !tasks.empty(); });
              if (stop && tasks.empty()) {
                return;
              }
              task = std::move(tasks.front());
              tasks.pop();
            }
            task();
          }
        });
      }
    } catch (...) {
      shutdown();
      throw;
    }
  }

  template <class F> auto enqueue(F &&f) {
    std::packaged_task task(std::forward<F>(f));
    auto result = task.get_future();
    {
      std::unique_lock lock(queue_mutex);
      if (stop) {
        throw std::runtime_error("enqueue on stopped ThreadPool");
      }
      tasks.emplace(std::move(task));
    }
    condition.notify_one();
    return result;
  }

  ~ThreadPool() { shutdown(); }

private:
  void shutdown() {
    {
      std::unique_lock lock(queue_mutex);
      stop = true;
    }
    condition.notify_all();
    for (auto &worker : workers) {
      worker.join();
    }
  }

  std::vector<std::thread> workers;
  std::queue<std::move_only_function<void()>> tasks;
  std::mutex queue_mutex;
  std::condition_variable condition;
  bool stop = false;
};
