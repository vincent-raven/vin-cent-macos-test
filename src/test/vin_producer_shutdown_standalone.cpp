
#include <atomic>
#include <chrono>
#include <thread>
#include <iostream>
#include <boost/thread.hpp>
#include "lottery.cpp"

// Controlled private worker: no chain, wallet, producer startup or network.
static void StartControlledWorker(
    std::atomic<bool>& entered,
    std::atomic<bool>& completed,
    std::atomic<int>& resources)
{
    using namespace lottery;
    LOCK(cs_producer);
    if (g_producerThreads)
        throw std::runtime_error("Unexpected existing producer group");
    g_producerThreads = new boost::thread_group();
    g_producerThreads->create_thread([&]() {
        {
            struct Resource {
                std::atomic<int>& count;
                explicit Resource(std::atomic<int>& value) : count(value)
                { ++count; }
                ~Resource() { --count; }
            } resource(resources);
            entered.store(true);
            try {
                while (true)
                    boost::this_thread::sleep(
                        boost::posix_time::milliseconds(100));
            } catch (const boost::thread_interrupted&) {
                // Non-interruptible cleanup must finish before Stop returns.
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        }
        completed.store(true);
    });
}

static void WaitForEntry(std::atomic<bool>& entered)
{
    const auto deadline = std::chrono::steady_clock::now() +
        std::chrono::seconds(5);
    while (!entered.load() && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    if (!entered.load())
        throw std::runtime_error("Controlled worker did not start");
}

int main()
{
    int checks=0, failures=0;
    std::atomic<bool> entered(false),completed(false);
    std::atomic<int> resources(0);
    auto check=[&](bool ok,const char* label) {
        ++checks;
        if (!ok) ++failures;
        std::cout<<(ok ? "PASS: " : "FAIL: ")<<label<<'\n';
    };
    try {
        lottery::StopProducer();
        check(!lottery::IsProducerRunning(),
              "shutdown without a producer group remains harmless");

        StartControlledWorker(entered,completed,resources);
        WaitForEntry(entered);
        check(lottery::IsProducerRunning() && resources.load()==1 &&
              !completed.load(),
              "public status recognizes a live controlled producer worker");

        lottery::StopProducer();
        check(completed.load() && resources.load()==0 &&
              !lottery::IsProducerRunning(),
              "StopProducer waits for worker cleanup before returning");

        entered.store(false);
        completed.store(false);
        StartControlledWorker(entered,completed,resources);
        WaitForEntry(entered);
        lottery::StopProducer();
        check(completed.load() && resources.load()==0 &&
              !lottery::IsProducerRunning(),
              "a replacement worker group also stops completely");

        lottery::StopProducer();
        lottery::StopProducer();
        check(!lottery::IsProducerRunning() && resources.load()==0,
              "repeated shutdown remains idempotent");
    } catch (const std::exception& error) {
        check(false,error.what());
    }
    lottery::StopProducer();
    std::cout<<"CHECKS: "<<checks<<"\nFAILURES: "<<failures<<'\n';
    return checks==5 && failures==0 ? 0 : 1;
}
