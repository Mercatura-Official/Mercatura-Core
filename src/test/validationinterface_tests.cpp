// Copyright (c) 2020-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <boost/test/unit_test.hpp>
#include <consensus/validation.h>
#include <primitives/block.h>
#include <scheduler.h>
#include <test/util/setup_common.h>
#include <util/check.h>
#include <validationinterface.h>

#include <atomic>
#include <chrono>
#include <future>
#include <stdexcept>
#include <memory>

BOOST_FIXTURE_TEST_SUITE(validationinterface_tests, ChainTestingSetup)

struct TestSubscriberNoop final : public CValidationInterface {
    void BlockChecked(const std::shared_ptr<const CBlock>&, const BlockValidationState&) override {}
};

BOOST_AUTO_TEST_CASE(unregister_validation_interface_race)
{
    std::atomic<bool> generate{true};

    // Start thread to generate notifications
    std::thread gen{[&] {
        BlockValidationState state_dummy;
        while (generate) {
            m_node.validation_signals->BlockChecked(std::make_shared<const CBlock>(), state_dummy);
        }
    }};

    // Start thread to consume notifications
    std::thread sub{[&] {
        // keep going for about 1 sec, which is 250k iterations
        for (int i = 0; i < 250000; i++) {
            auto sub = std::make_shared<TestSubscriberNoop>();
            m_node.validation_signals->RegisterSharedValidationInterface(sub);
            m_node.validation_signals->UnregisterSharedValidationInterface(sub);
        }
        // tell the other thread we are done
        generate = false;
    }};

    gen.join();
    sub.join();
    BOOST_CHECK(!generate);
}

class TestInterface : public CValidationInterface
{
public:
    TestInterface(ValidationSignals& signals, std::function<void()> on_call = nullptr, std::function<void()> on_destroy = nullptr)
        : m_on_call(std::move(on_call)), m_on_destroy(std::move(on_destroy)), m_signals{signals}
    {
    }
    virtual ~TestInterface()
    {
        if (m_on_destroy) m_on_destroy();
    }
    void BlockChecked(const std::shared_ptr<const CBlock>& block, const BlockValidationState& state) override
    {
        if (m_on_call) m_on_call();
    }
    void Call()
    {
        BlockValidationState state;
        m_signals.BlockChecked(std::make_shared<const CBlock>(), state);
    }
    std::function<void()> m_on_call;
    std::function<void()> m_on_destroy;
    ValidationSignals& m_signals;
};

// Regression test to ensure UnregisterAllValidationInterfaces calls don't
// destroy a validation interface while it is being called. Bug:
// https://github.com/bitcoin/bitcoin/pull/18551
BOOST_AUTO_TEST_CASE(unregister_all_during_call)
{
    bool destroyed = false;
    auto shared{std::make_shared<TestInterface>(
        *m_node.validation_signals,
        [&] {
            // First call should decrements reference count 2 -> 1
            m_node.validation_signals->UnregisterAllValidationInterfaces();
            BOOST_CHECK(!destroyed);
            // Second call should not decrement reference count 1 -> 0
            m_node.validation_signals->UnregisterAllValidationInterfaces();
            BOOST_CHECK(!destroyed);
        },
        [&] { destroyed = true; })};
    m_node.validation_signals->RegisterSharedValidationInterface(shared);
    BOOST_CHECK(shared.use_count() == 2);
    shared->Call();
    BOOST_CHECK(shared.use_count() == 1);
    BOOST_CHECK(!destroyed);
    shared.reset();
    BOOST_CHECK(destroyed);
}

// A throwing callback must not retain the dispatcher's active reference.
BOOST_AUTO_TEST_CASE(exception_releases_invocation_reference)
{
    auto callback = std::make_shared<TestInterface>(*m_node.validation_signals, [] {
        throw std::runtime_error("controlled callback failure");
    });
    std::weak_ptr<TestInterface> weak = callback;
    m_node.validation_signals->RegisterSharedValidationInterface(callback);
    BOOST_CHECK_THROW(callback->Call(), std::runtime_error);
    m_node.validation_signals->UnregisterSharedValidationInterface(callback);
    callback.reset();
    BOOST_CHECK(weak.expired());
}

BOOST_AUTO_TEST_CASE(scoped_registration_all_exit_paths)
{
    auto& signals = *m_node.validation_signals;
    for (int exit : {0,1,2}) {
        int calls{0};
        auto callback = std::make_shared<TestInterface>(signals,[&] { ++calls; });
        std::weak_ptr<TestInterface> weak = callback;
        auto scope = [&] {
            ScopedValidationInterfaceRegistration registration{signals,callback};
            callback->Call();
            if (exit == 1) return;
            if (exit == 2) throw std::runtime_error("scope failure");
        };
        if (exit == 2) BOOST_CHECK_THROW(scope(),std::runtime_error);
        else BOOST_CHECK_NO_THROW(scope());
        BlockValidationState state;
        signals.BlockChecked(std::make_shared<const CBlock>(),state);
        BOOST_CHECK_EQUAL(calls,1);
        callback.reset();
        BOOST_CHECK(weak.expired());
    }
}

BOOST_AUTO_TEST_CASE(throwing_self_unregister_and_subsequent_dispatch)
{
    auto& signals = *m_node.validation_signals;
    BlockValidationState state;
    auto block = std::make_shared<const CBlock>();
    for (bool self : {false,true}) for (int repeat=0;repeat<16;++repeat) {
        int following_calls{0};
        std::shared_ptr<TestInterface> callback;
        callback = std::make_shared<TestInterface>(signals,[&] {
            if (self) signals.UnregisterSharedValidationInterface(callback);
            throw std::runtime_error("callback failure");
        });
        auto following = std::make_shared<TestInterface>(signals,[&] { ++following_calls; });
        std::weak_ptr<TestInterface> weak=callback;
        signals.RegisterSharedValidationInterface(callback);
        ScopedValidationInterfaceRegistration next{signals,following};
        BOOST_CHECK_THROW(signals.BlockChecked(block,state),std::runtime_error);
        BOOST_CHECK_EQUAL(following_calls,0); // Exceptions still stop this dispatch.
        BOOST_CHECK_EQUAL(callback.use_count(),self?1:2);
        signals.UnregisterSharedValidationInterface(callback);
        callback.reset();
        BOOST_CHECK(weak.expired());
        signals.BlockChecked(block,state);
        BOOST_CHECK_EQUAL(following_calls,1);
    }
}

BOOST_AUTO_TEST_CASE(unregister_active_callback_normal_and_exception)
{
    using namespace std::chrono_literals;
    auto& signals = *m_node.validation_signals;
    for (bool throws : {false,true}) {
        std::promise<void> entered, release;
        auto started=entered.get_future();
        auto gate=release.get_future().share();
        auto callback=std::make_shared<TestInterface>(signals,[&] {
            entered.set_value();
            if (gate.wait_for(10s)!=std::future_status::ready) throw std::runtime_error("gate timeout");
            if (throws) throw std::runtime_error("active failure");
        });
        std::weak_ptr<TestInterface> weak=callback;
        signals.RegisterSharedValidationInterface(callback);
        auto invocation=std::async(std::launch::async,[&] {
            BlockValidationState state;
            signals.BlockChecked(std::make_shared<const CBlock>(),state);
        });
        const bool active=started.wait_for(10s)==std::future_status::ready;
        BOOST_CHECK(active);
        signals.UnregisterSharedValidationInterface(callback);
        callback.reset();
        if (active) BOOST_CHECK(!weak.expired());
        release.set_value();
        BOOST_CHECK(invocation.wait_for(10s)==std::future_status::ready);
        if (throws) BOOST_CHECK_THROW(invocation.get(),std::runtime_error);
        else BOOST_CHECK_NO_THROW(invocation.get());
        BOOST_CHECK(weak.expired());
    }
}

BOOST_AUTO_TEST_CASE(nested_registration_and_dispatch)
{
    auto& signals=*m_node.validation_signals;
    int outer_calls{0},inner_calls{0};
    bool nested{false};
    auto inner=std::make_shared<TestInterface>(signals,[&] { ++inner_calls; });
    auto outer=std::make_shared<TestInterface>(signals,[&] {
        ++outer_calls;
        if (nested) return;
        nested=true;
        ScopedValidationInterfaceRegistration registration{signals,inner};
        BlockValidationState state;
        signals.BlockChecked(std::make_shared<const CBlock>(),state);
    });
    ScopedValidationInterfaceRegistration registration{signals,outer};
    outer->Call();
    BOOST_CHECK_EQUAL(outer_calls,2);
    BOOST_CHECK_EQUAL(inner_calls,1);
    outer->Call();
    BOOST_CHECK_EQUAL(outer_calls,3);
    BOOST_CHECK_EQUAL(inner_calls,1);
}

BOOST_AUTO_TEST_CASE(scoped_exception_with_active_invocation)
{
    using namespace std::chrono_literals;
    auto& signals=*m_node.validation_signals;
    std::promise<void> entered,release;
    auto started=entered.get_future();
    auto gate=release.get_future().share();
    auto callback=std::make_shared<TestInterface>(signals,[&] {
        entered.set_value();
        if (gate.wait_for(10s)!=std::future_status::ready) throw std::runtime_error("gate timeout");
    });
    std::weak_ptr<TestInterface> weak=callback;
    std::future<void> invocation;
    auto scope=[&] {
        ScopedValidationInterfaceRegistration registration{signals,callback};
        invocation=std::async(std::launch::async,[&] {
            BlockValidationState state;
            signals.BlockChecked(std::make_shared<const CBlock>(),state);
        });
        const bool active=started.wait_for(10s)==std::future_status::ready;
        BOOST_CHECK(active);
        throw std::runtime_error("scope failure while active");
    };
    BOOST_CHECK_THROW(scope(),std::runtime_error);
    callback.reset();
    BOOST_CHECK(!weak.expired());
    release.set_value();
    BOOST_CHECK(invocation.wait_for(10s)==std::future_status::ready);
    BOOST_CHECK_NO_THROW(invocation.get());
    BOOST_CHECK(weak.expired());
}

BOOST_AUTO_TEST_SUITE_END()
