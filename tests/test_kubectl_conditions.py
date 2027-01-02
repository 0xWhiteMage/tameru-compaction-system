from tameru.agent_formats import detect_test_runner, preprocess_test_output
from tameru.compress_context import compress_context

NODE_DESCRIBE = """\
Name: node-1
Roles: worker
Labels:
  label1=value1
  label2=value2
  label3=value3
  label4=value4
  label5=value5
Conditions:
  Type  Status  LastHeartbeatTime  LastTransitionTime  Reason  Message
  ----  ------  -----------------  ------------------  ------  -------
  Ready True 2026-01-01T00:00:00Z 2026-01-01T00:00:00Z KubeletReady kubelet is ready
  MemoryPressure False 2026-01-01T00:00:00Z 2026-01-01T00:00:00Z KubeletHasSufficientMemory kubelet has sufficient memory
  DiskPressure True 2026-01-01T00:00:00Z 2026-01-01T00:00:00Z KubeletHasDiskPressure kubelet has disk pressure
  PIDPressure False 2026-01-01T00:00:00Z 2026-01-01T00:00:00Z KubeletHasSufficientPID kubelet has sufficient PIDs
  KernelDeadlock False 2026-01-01T00:00:00Z 2026-01-01T00:00:00Z KubeletHasNoKernelDeadlock no kernel deadlock
  NetworkUnavailable False 2026-01-01T00:00:00Z 2026-01-01T00:00:00Z NetworkReady network is ready
  RootInodesPressure False 2026-01-01T00:00:00Z 2026-01-01T00:00:00Z KubeletHasSufficientInodes kubelet has sufficient inodes
  SwapPressure False 2026-01-01T00:00:00Z 2026-01-01T00:00:00Z KubeletHasNoSwapPressure no swap pressure
Events:
  Type    Reason            Age   From             Message
  ----    ------            ---   ----             -------
  Normal  Scheduled         1m    default-scheduler Successfully assigned default/pod-1 to node-1
"""

POD_DESCRIBE = """\
Name: pod-1
Namespace: default
Node: node-1/10.0.0.1
Conditions:
  Type  Status  LastTransitionTime  Reason  Message
  ----  ------  ------------------  ------  -------
  Initialized True 2026-01-01T00:00:00Z ContainersReady all containers have started
  Ready False 2026-01-01T00:00:00Z ContainersNotReady containers with unready status: app
  ContainersReady False 2026-01-01T00:00:00Z ContainersNotReady containers with unready status: app
  PodScheduled True 2026-01-01T00:00:00Z DefaultSchedulingGated scheduled
Events:
  Type    Reason   Age   From     Message
  ----    ------   ---   ----     -------
  Normal  Pulled   1m    kubelet  Container image "app:1" already present on machine
"""


def test_node_conditions_keep_abnormal_and_ready():
    assert detect_test_runner(NODE_DESCRIBE) == "kubectl"
    out = preprocess_test_output(NODE_DESCRIBE, "")
    assert "LastHeartbeatTime" in out
    assert "DiskPressure True" in out
    assert "Ready True" in out
    assert "MemoryPressure False" not in out
    assert "KernelDeadlock False" not in out


def test_node_conditions_query_rekeeps_memory_pressure():
    assert detect_test_runner(NODE_DESCRIBE) == "kubectl"
    out = preprocess_test_output(NODE_DESCRIBE, "is MemoryPressure ok")
    assert "MemoryPressure False" in out


def test_pod_conditions_small_table_kept():
    assert detect_test_runner(POD_DESCRIBE) == "kubectl"
    out = preprocess_test_output(POD_DESCRIBE, "")
    for token in ("Initialized True", "Ready False", "ContainersReady False", "PodScheduled True"):
        assert token in out


def test_large_conditions_keep_failing_false_and_diagnostic_rows():
    text = """\
Name: api-pod-1
Namespace: prod
Node: node-1/10.0.0.1
Labels:
  app=api
  env=prod
  team=core
  tier=backend
  version=v2
  region=us-east-1
Conditions:
  Type                        Status  LastTransitionTime    Reason                      Message
  ----                        ------  ------------------    ------                      -------
  DisruptionTarget            False   2026-01-01T00:00:00Z  NoDisruption                no disruption target
  MemoryPressure              False   2026-01-01T00:00:00Z  KubeletHasSufficientMemory  kubelet has sufficient memory
  NetworkUnavailable          False   2026-01-01T00:00:00Z  NetworkReady                network is ready
  KernelErrors                False   2026-01-01T00:00:00Z  NoError                     no error detected
  PodReadyToStartContainers   True    2026-01-01T00:00:00Z
  Initialized                 False   2026-01-01T00:00:00Z  ContainersNotInitialized    containers with incomplete status: [init-db]
  Ready                       False   2026-01-01T00:00:00Z  ContainersNotReady          containers with unready status: [app]
  ContainersReady             False   2026-01-01T00:00:00Z  ContainersNotReady          containers with unready status: [app]
  PodScheduled                False   2026-01-01T00:00:00Z  Unschedulable               0/3 nodes are available: 3 Insufficient memory
  DatabaseReady               False   2026-01-01T00:00:00Z  Waiting                     waiting for primary
  CustomCheck                 False   2026-01-01T00:00:00Z  SecretMount                 Permission denied reading /etc/secret
  CustomGate                  False   2026-01-01T00:00:00Z  ProbeFailed                 backend health check failed
Events:
  Type    Reason   Age   From     Message
  ----    ------   ---   ----     -------
  Normal  Pulled   1m    kubelet  Container image "app:1" already present on machine
"""
    assert detect_test_runner(text) == "kubectl"
    out = preprocess_test_output(text, "")
    for kept in (
        "Initialized                 False",
        "Ready                       False",
        "ContainersReady             False",
        "PodScheduled                False",
        "DatabaseReady               False",
        "Permission denied reading /etc/secret",
        "ProbeFailed",
    ):
        assert kept in out
    for dropped in (
        "DisruptionTarget            False",
        "MemoryPressure              False",
        "NetworkUnavailable          False",
        "KernelErrors                False",
    ):
        assert dropped not in out


def test_two_column_pod_conditions_over_five_rows_keep_failing_false():
    text = """\
Name: web-pod-1
Namespace: prod
Node: node-2/10.0.0.2
Labels:
  app=web
  env=prod
  team=core
  tier=frontend
  version=v3
  region=us-west-2
Conditions:
  Type                        Status
  DisruptionTarget            False
  PodResizePending            False
  PodReadyToStartContainers   False
  Initialized                 False
  Ready                       False
  ContainersReady             False
  PodScheduled                False
Events:
  Type    Reason   Age   From     Message
  ----    ------   ---   ----     -------
  Normal  Pulled   1m    kubelet  Container image "web:3" already present on machine
"""
    assert detect_test_runner(text) == "kubectl"
    out = preprocess_test_output(text, "")
    for kept in (
        "PodReadyToStartContainers   False",
        "Initialized                 False",
        "Ready                       False",
        "ContainersReady             False",
        "PodScheduled                False",
    ):
        assert kept in out
    assert "DisruptionTarget            False" not in out
    assert "PodResizePending            False" not in out

    res = compress_context(text, "", ccr=False, citations=False)
    assert "ContainersReady             False" in res.compressed_text
    assert "PodScheduled                False" in res.compressed_text


def test_deployment_and_crd_conditions_over_five_rows_keep_failing_false():
    text = """\
Name: payments-api
Namespace: prod
Replicas: 3 desired | 3 updated | 3 total | 1 available | 2 unavailable
Labels:
  app=payments-api
  env=prod
  team=payments
  tier=backend
  version=v4
  region=eu-west-1
Conditions:
  Type            Status  Reason
  ----            ------  ------
  ReplicaFailure  False   NoReplicaFailure
  Stalled         False   NotStalled
  Degraded        False   Healthy
  Available       False   MinimumReplicasUnavailable
  Progressing     False   ProgressDeadlineExceeded
  Synced          False   OutOfSync
  Accepted        False   InvalidRoute
Events:
  Type    Reason   Age   From                   Message
  ----    ------   ---   ----                   -------
  Normal  Scaled   2m    deployment-controller  Scaled up replica set payments-api-abc to 3
"""
    assert detect_test_runner(text) == "kubectl"
    out = preprocess_test_output(text, "")
    for kept in (
        "Available       False   MinimumReplicasUnavailable",
        "Progressing     False   ProgressDeadlineExceeded",
        "Synced          False   OutOfSync",
        "Accepted        False   InvalidRoute",
    ):
        assert kept in out
    assert "ReplicaFailure  False" not in out
    assert "Stalled         False" not in out
    assert "Degraded        False" not in out
