// Modified by SciGet Contributors from upstream commit c0b3e12c: priority class.

package driver

import (
	"strconv"

	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func (d *Driver) helperPod(vol *Volume) *core.Pod {
	noToken, grace := false, int64(60)
	pod := &core.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: helperName(vol), Namespace: d.cfg.Namespace,
			Labels:          map[string]string{Group + "/volume": vol.Name, Group + "/helper": helperName(vol)},
			OwnerReferences: owner(vol),
			Annotations:     map[string]string{"cluster-autoscaler.kubernetes.io/safe-to-evict": "false"},
		},
		Spec: core.PodSpec{
			ServiceAccountName: "cryptbridge-helper", AutomountServiceAccountToken: &noToken,
			RestartPolicy: core.RestartPolicyAlways, TerminationGracePeriodSeconds: &grace,
			Affinity:    helperAffinity(vol.Status.Node),
			Tolerations: d.podTolerations(),
			Containers:  []core.Container{d.helperContainer(vol)},
			Volumes:     d.helperVolumes(vol),
		},
	}
	pod.Spec.PriorityClassName = d.cfg.HelperPriority
	if d.cfg.PullSecret != "" {
		pod.Spec.ImagePullSecrets = []core.LocalObjectReference{{Name: d.cfg.PullSecret}}
	}
	return pod
}

func helperAffinity(node string) *core.Affinity {
	term := core.NodeSelectorTerm{MatchFields: []core.NodeSelectorRequirement{
		{Key: "metadata.name", Operator: core.NodeSelectorOpIn, Values: []string{node}},
	}}
	return &core.Affinity{NodeAffinity: &core.NodeAffinity{
		RequiredDuringSchedulingIgnoredDuringExecution: &core.NodeSelector{
			NodeSelectorTerms: []core.NodeSelectorTerm{term},
		},
	}}
}

func (d *Driver) podTolerations() []core.Toleration {
	base := []core.Toleration{
		{
			Key: "node.kubernetes.io/not-ready", Operator: core.TolerationOpExists,
			Effect: core.TaintEffectNoExecute,
		},
		{
			Key: "node.kubernetes.io/unreachable", Operator: core.TolerationOpExists,
			Effect: core.TaintEffectNoExecute,
		},
	}
	return append(base, d.cfg.Tolerations...)
}

func (d *Driver) helperContainer(vol *Volume) core.Container {
	privileged := true
	resources := core.ResourceList{
		core.ResourceCPU:    resource.MustParse(d.cfg.HelperCPU),
		core.ResourceMemory: resource.MustParse(d.cfg.HelperMemory),
	}
	return core.Container{
		Name: "helper", Image: d.cfg.Image, ImagePullPolicy: core.PullIfNotPresent,
		Command: []string{"/cryptbridge"}, Args: helperArgs(vol),
		Env: []core.EnvVar{{
			Name: "POD_UID", ValueFrom: &core.EnvVarSource{
				FieldRef: &core.ObjectFieldSelector{FieldPath: "metadata.uid"},
			},
		}},
		SecurityContext: &core.SecurityContext{Privileged: &privileged},
		Resources:       core.ResourceRequirements{Requests: resources, Limits: resources},
		VolumeDevices:   []core.VolumeDevice{{Name: "backing", DevicePath: "/dev/base"}},
		VolumeMounts: []core.VolumeMount{
			{Name: "export", MountPath: "/export", MountPropagation: propagation()},
		},
		ReadinessProbe: &core.Probe{ProbeHandler: core.ProbeHandler{Exec: &core.ExecAction{
			Command: []string{"/bin/sh", "-ec", "test -b /export/device && test -s /export/ready.json"},
		}}, PeriodSeconds: 2, TimeoutSeconds: 2},
	}
}

func helperArgs(vol *Volume) []string {
	return []string{
		"helper", "--root=/export", "--id=" + vol.Name, "--volume-uid=" + string(vol.UID),
		"--pvc-uid=" + vol.Status.PVCUID, "--epoch=" + strconv.FormatInt(vol.Status.Epoch, 10),
		"--node=" + vol.Status.Node,
	}
}

func (d *Driver) helperVolumes(vol *Volume) []core.Volume {
	dir := core.HostPathDirectoryOrCreate
	return []core.Volume{
		{
			Name: "backing", VolumeSource: core.VolumeSource{
				PersistentVolumeClaim: &core.PersistentVolumeClaimVolumeSource{ClaimName: vol.Name},
			},
		},
		{
			Name: "export", VolumeSource: core.VolumeSource{
				HostPath: &core.HostPathVolumeSource{Path: d.exportPath(vol), Type: &dir},
			},
		},
	}
}

func propagation() *core.MountPropagationMode {
	mode := core.MountPropagationBidirectional
	return &mode
}
