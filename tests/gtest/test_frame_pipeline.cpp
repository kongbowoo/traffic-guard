#include <gtest/gtest.h>
#include <array>
#include <cstdint>

extern "C" {
#include "app/frame_pipeline.h"
}

namespace {
// Capture only the external TX boundary. The real production pipeline still
// owns validation, policy ordering, peer selection and all counters.
class FramePipeline : public ::testing::Test {
protected:
    struct Transport {
        tg_frame_action decision = TG_FRAME_PASS;
        int transform_result = 0;
        unsigned sent = 0;
        unsigned transformed = 0;
        unsigned peer = 0;
    } transport;
    std::array<std::uint8_t, 64> bytes{};
    tg_frame_view frame{bytes.data(), bytes.size(), bytes.size(), 11};
    tg_frame_pipeline pipeline{};

    static tg_frame_action Inspect(void *context, const tg_frame_view *)
    {
        return static_cast<Transport *>(context)->decision;
    }

    static int Send(void *context, unsigned peer, const tg_frame_view *)
    {
        auto &tx = *static_cast<Transport *>(context);
        ++tx.sent;
        tx.peer = peer;
        return 0;
    }

    static int Transform(void *context, unsigned peer, const tg_frame_view *)
    {
        auto &tx = *static_cast<Transport *>(context);
        ++tx.transformed;
        tx.peer = peer;
        return tx.transform_result;
    }

    void SetUp() override
    {
        pipeline.inline_mode = true;
        pipeline.ports[0] = 11;
        pipeline.ports[1] = 22;
        pipeline.inspect = Inspect;
        pipeline.send = Send;
        pipeline.transform = Transform;
        pipeline.context = &transport;
    }
};

TEST_F(FramePipeline, MonitorDoesNotTransformOrDropRealTraffic)
{
    transport.decision = TG_FRAME_DROP;
    transport.transform_result = 1;
    ASSERT_EQ(tg_frame_process(&pipeline, &frame), 0);
    EXPECT_EQ(pipeline.would_drop, 1U);
    EXPECT_EQ(pipeline.dropped, 0U);
    EXPECT_EQ(pipeline.transformed, 0U);
    EXPECT_EQ(pipeline.forwarded, 1U);
    EXPECT_EQ(transport.sent, 1U);
    EXPECT_EQ(transport.peer, 22U);
}

TEST_F(FramePipeline, EnforcedDropPrecedesTransform)
{
    pipeline.enforce = true;
    transport.decision = TG_FRAME_DROP;
    ASSERT_EQ(tg_frame_process(&pipeline, &frame), 0);
    EXPECT_EQ(pipeline.dropped, 1U);
    EXPECT_EQ(transport.transformed, 0U);
    EXPECT_EQ(transport.sent, 0U);
}

TEST_F(FramePipeline, ConsumedFrameIsNotForwardedAgain)
{
    pipeline.enforce = true;
    transport.transform_result = 1;
    ASSERT_EQ(tg_frame_process(&pipeline, &frame), 0);
    EXPECT_EQ(pipeline.transformed, 1U);
    EXPECT_EQ(pipeline.forwarded, 0U);
    EXPECT_EQ(transport.transformed, 1U);
    EXPECT_EQ(transport.sent, 0U);
    EXPECT_EQ(transport.peer, 22U);
}

TEST_F(FramePipeline, TransformFailureNeverForwardsOriginalFrame)
{
    pipeline.enforce = true;
    transport.transform_result = -1;
    EXPECT_EQ(tg_frame_process(&pipeline, &frame), -1);
    EXPECT_EQ(pipeline.tx_errors, 1U);
    EXPECT_EQ(pipeline.forwarded, 0U);
    EXPECT_EQ(transport.sent, 0U);
}

TEST_F(FramePipeline, TruncatedFrameNeverReachesTransport)
{
    pipeline.enforce = true;
    --frame.captured_len;
    EXPECT_EQ(tg_frame_process(&pipeline, &frame), -1);
    EXPECT_EQ(pipeline.rejected, 1U);
    EXPECT_EQ(transport.transformed, 0U);
    EXPECT_EQ(transport.sent, 0U);
}

TEST_F(FramePipeline, ReverseIngressUsesOppositePort)
{
    frame.ingress = 22;
    ASSERT_EQ(tg_frame_process(&pipeline, &frame), 0);
    EXPECT_EQ(transport.peer, 11U);
    EXPECT_EQ(pipeline.forwarded, 1U);
}
} // namespace
