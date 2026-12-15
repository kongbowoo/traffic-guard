# Chapter 40: Dynamic DDoS Policy Optimization and Stable Control

![Figure 40-1](figures/ch40/fig-40-01.en.svg)

*Figure 40-1 (conceptual illustration).*

Static thresholds struggle with legitimate peaks, attack bursts and changing service capacity. This chapter designs a controller driven by traffic, drops and resource feedback. It belongs in the control plane; never call a remote policy API for every packet.

## 40.1 Closed-loop architecture

~~~mermaid
flowchart LR
 M["Data-plane metrics"] --> W["Window aggregation"]
 S["Service CPU / memory"] --> W
 W --> D["Detection and capacity model"]
 D --> P["Policy optimizer"]
 P --> G["Guardrails / hysteresis"]
 G --> A["Policy API"]
 A --> V["Versioned policy publish"]
 V --> DP["DPDK workers"]
 DP --> M
~~~

Inputs may include target-IP ingress/egress traffic, policy drop counters, RX missed, worker CPU, mempool watermarks, and API Gateway/server CPU, memory and success rate. Define each metric's sampling window, source, delay and missing-value handling.

## 40.2 Objectives and constraints

The objective is not to maximize drops. It is to suppress attack load while preserving legitimate success and service safety. Control variables may include global/service/source token budgets, connection rates, challenge/cleaning levels or upstream diversion.

Set hard bounds: policy minimum/maximum, maximum step per update, minimum hold time, cooldown, API rate limit, emergency rollback threshold and manual override. On API failure, retain the last known-good policy.

## 40.3 Example controller

Aggregate sliding-window metrics, let the detector produce a risk level, then use a finite-state controller:

- NORMAL: metrics remain within baseline; no policy change.
- WATCH: multiple signals deviate; observe more frequently but do not immediately block aggressively.
- MITIGATE: capacity/risk criteria are met; tighten budgets in bounded steps.
- RECOVER: metrics remain healthy; relax policy gradually.
- MANUAL: an operator takes control and automation pauses.

Use separate enter/exit thresholds (hysteresis) to avoid oscillation. A drop increase alone does not prove an attack; link congestion, RX-ring pressure, CPU saturation or egress backpressure may also cause drops.

## 40.4 Explainable decisions

Record the input snapshot, window, baseline version, trigger, old/new policy, adjustment step, API response, controller/operator identity and rollback state. The controller must explain why it changed a policy.

## 40.5 Lab and review

Replay legitimate peaks, attack bursts, distributed low-rate traffic, link congestion, service CPU pressure and missing metrics. Compare fixed thresholds with dynamic control using legitimate success, attack suppression, false positives, convergence time, policy-change count and rollback count.

1. Why must policy optimization stay out of the per-packet path?
2. Why does a higher drop count not necessarily mean an attack intensified?
3. What do hysteresis, cooldown and maximum step each prevent?
4. How does the system preserve consistency when the policy API fails?
5. Define transition conditions for NORMAL/WATCH/MITIGATE/RECOVER.
