package main

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"testing"

	"github.com/robertlestak/cert-manager-sync/pkg/state"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func typedSecret(ns, name string, typ corev1.SecretType, syncEnabled bool, finalizer bool) *corev1.Secret {
	s := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Type:       typ,
		Data: map[string][]byte{
			"tls.crt": []byte("cert"),
			"tls.key": []byte("key"),
		},
	}
	if syncEnabled {
		s.Annotations = map[string]string{state.OperatorName + "/sync-enabled": "true"}
	}
	if finalizer {
		s.Finalizers = []string{state.FinalizerName()}
	}
	return s
}

func newCheckLogger() (*log.Entry, *logtest.Hook) {
	logger, hook := logtest.NewNullLogger()
	return log.NewEntry(logger), hook
}

// hiddenSecretWarnings returns the per-secret warnings the check logged.
func hiddenSecretWarnings(hook *logtest.Hook) []*log.Entry {
	var out []*log.Entry
	for _, e := range hook.AllEntries() {
		if e.Level == log.WarnLevel && e.Data["name"] != nil {
			out = append(out, e)
		}
	}
	return out
}

func lastAffectedCount(t *testing.T, hook *logtest.Hook) int {
	t.Helper()
	for i := len(hook.AllEntries()) - 1; i >= 0; i-- {
		if n, ok := hook.AllEntries()[i].Data["affected"]; ok {
			return n.(int)
		}
	}
	t.Fatal("no summary logged")
	return 0
}

func objs(secrets ...*corev1.Secret) []runtime.Object {
	out := make([]runtime.Object, len(secrets))
	for i, s := range secrets {
		out[i] = s
	}
	return out
}

func TestCheckSecretTypeFilter_InactiveFilterDoesNothing(t *testing.T) {
	clearDeleteEnv(t)
	for _, filter := range []string{"", "none"} {
		client := fake.NewClientset(objs(typedSecret("ns", "opaque", corev1.SecretTypeOpaque, true, true))...)
		l, hook := newCheckLogger()
		err := checkSecretTypeFilter(context.Background(), l, client, filter, true, secretTypeCheckPageSize)
		require.NoError(t, err)
		assert.Empty(t, client.Actions(), "filter %q should not list secrets", filter)
		assert.Empty(t, hook.AllEntries())
	}
}

func TestCheckSecretTypeFilter_NoAffectedSecrets(t *testing.T) {
	clearDeleteEnv(t)
	client := fake.NewClientset(objs(
		typedSecret("ns", "tls", corev1.SecretTypeTLS, true, true),
		typedSecret("ns", "plain", corev1.SecretTypeOpaque, false, false),
	)...)
	l, hook := newCheckLogger()
	err := checkSecretTypeFilter(context.Background(), l, client, string(corev1.SecretTypeTLS), true, secretTypeCheckPageSize)
	require.NoError(t, err)
	assert.Empty(t, hiddenSecretWarnings(hook))
	assert.Equal(t, 0, lastAffectedCount(t, hook))

	require.Len(t, client.Actions(), 1)
	restrictions := client.Actions()[0].(k8stesting.ListAction).GetListRestrictions()
	assert.Equal(t, "type!=kubernetes.io/tls", restrictions.Fields.String())
}

func TestCheckSecretTypeFilter_OpaqueWithFinalizer(t *testing.T) {
	clearDeleteEnv(t)
	client := fake.NewClientset(objs(typedSecret("ns", "fin", corev1.SecretTypeOpaque, false, true))...)
	l, hook := newCheckLogger()
	err := checkSecretTypeFilter(context.Background(), l, client, string(corev1.SecretTypeTLS), false, secretTypeCheckPageSize)
	require.NoError(t, err)

	warnings := hiddenSecretWarnings(hook)
	require.Len(t, warnings, 1)
	w := warnings[0]
	assert.Equal(t, "ns", w.Data["namespace"])
	assert.Equal(t, "fin", w.Data["name"])
	assert.Equal(t, "Opaque", w.Data["type"])
	assert.Equal(t, true, w.Data["hasFinalizer"])
	assert.Equal(t, false, w.Data["syncEnabled"])
	assert.Contains(t, w.Message, "deleting it will hang")
	assert.NotContains(t, w.Message, "stop syncing")
	assert.Equal(t, 1, lastAffectedCount(t, hook))
}

func TestCheckSecretTypeFilter_OpaqueWithSyncAnnotationsOnly(t *testing.T) {
	clearDeleteEnv(t)
	client := fake.NewClientset(objs(typedSecret("ns", "synced", corev1.SecretTypeOpaque, true, false))...)
	l, hook := newCheckLogger()
	err := checkSecretTypeFilter(context.Background(), l, client, string(corev1.SecretTypeTLS), false, secretTypeCheckPageSize)
	require.NoError(t, err)

	warnings := hiddenSecretWarnings(hook)
	require.Len(t, warnings, 1)
	w := warnings[0]
	assert.Equal(t, "synced", w.Data["name"])
	assert.Equal(t, false, w.Data["hasFinalizer"])
	assert.Equal(t, true, w.Data["syncEnabled"])
	assert.Contains(t, w.Message, "stop syncing")
	assert.NotContains(t, w.Message, "hang")
	assert.Equal(t, 1, lastAffectedCount(t, hook))
}

func TestCheckSecretTypeFilter_FinalizerAndSyncAnnotations(t *testing.T) {
	clearDeleteEnv(t)
	client := fake.NewClientset(objs(typedSecret("ns", "both", corev1.SecretTypeOpaque, true, true))...)
	l, hook := newCheckLogger()
	require.NoError(t, checkSecretTypeFilter(context.Background(), l, client, string(corev1.SecretTypeTLS), false, secretTypeCheckPageSize))

	warnings := hiddenSecretWarnings(hook)
	require.Len(t, warnings, 1)
	assert.Contains(t, warnings[0].Message, "stop syncing")
	assert.Contains(t, warnings[0].Message, "hang")
}

func TestCheckSecretTypeFilter_NamespaceScoping(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
	}{
		{name: "disabled namespace", env: map[string]string{"DISABLED_NAMESPACES": "off"}},
		{name: "not in enabled namespaces", env: map[string]string{"ENABLED_NAMESPACES": "on"}},
		{name: "not the secrets namespace", env: map[string]string{"SECRETS_NAMESPACE": "on"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clearDeleteEnv(t)
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			client := fake.NewClientset(objs(
				typedSecret("off", "skipped", corev1.SecretTypeOpaque, true, true),
				typedSecret("on", "reported", corev1.SecretTypeOpaque, true, false),
			)...)
			l, hook := newCheckLogger()
			require.NoError(t, checkSecretTypeFilter(context.Background(), l, client, string(corev1.SecretTypeTLS), false, secretTypeCheckPageSize))

			warnings := hiddenSecretWarnings(hook)
			require.Len(t, warnings, 1)
			assert.Equal(t, "reported", warnings[0].Data["name"])
			assert.Equal(t, 1, lastAffectedCount(t, hook))
		})
	}
}

// paginate makes the fake clientset honour Limit and Continue, which it
// otherwise ignores, and records the options of every List call.
func paginate(client *fake.Clientset, secrets []*corev1.Secret, calls *[]metav1.ListOptions) {
	client.PrependReactor("list", "secrets", func(action k8stesting.Action) (bool, runtime.Object, error) {
		la := action.(k8stesting.ListActionImpl)
		opts := la.ListOptions
		*calls = append(*calls, opts)
		start := 0
		if opts.Continue != "" {
			start, _ = strconv.Atoi(opts.Continue)
		}
		end := min(start+int(opts.Limit), len(secrets))
		list := &corev1.SecretList{}
		for _, s := range secrets[start:end] {
			list.Items = append(list.Items, *s)
		}
		if end < len(secrets) {
			list.Continue = strconv.Itoa(end)
		}
		return true, list, nil
	})
}

func TestCheckSecretTypeFilter_Pagination(t *testing.T) {
	clearDeleteEnv(t)
	var secrets []*corev1.Secret
	for i := range 5 {
		// Every other secret is affected, so affected ones land on each page.
		secrets = append(secrets, typedSecret("ns", fmt.Sprintf("s%d", i), corev1.SecretTypeOpaque, i%2 == 0, false))
	}
	client := fake.NewClientset()
	var calls []metav1.ListOptions
	paginate(client, secrets, &calls)

	l, hook := newCheckLogger()
	require.NoError(t, checkSecretTypeFilter(context.Background(), l, client, string(corev1.SecretTypeTLS), false, 2))

	require.Len(t, calls, 3)
	for i, c := range calls {
		assert.Equal(t, int64(2), c.Limit)
		assert.Equal(t, "type!=kubernetes.io/tls", c.FieldSelector)
		if i == 0 {
			assert.Empty(t, c.Continue)
		} else {
			assert.Equal(t, strconv.Itoa(i*2), c.Continue)
		}
	}
	var names []string
	for _, w := range hiddenSecretWarnings(hook) {
		names = append(names, w.Data["name"].(string))
	}
	assert.Equal(t, []string{"s0", "s2", "s4"}, names)
	assert.Equal(t, 3, lastAffectedCount(t, hook))
}

func TestCheckSecretTypeFilter_StrictFailsOnAffected(t *testing.T) {
	clearDeleteEnv(t)
	client := fake.NewClientset(objs(typedSecret("ns", "synced", corev1.SecretTypeOpaque, true, false))...)
	l, _ := newCheckLogger()
	err := checkSecretTypeFilter(context.Background(), l, client, string(corev1.SecretTypeTLS), true, secretTypeCheckPageSize)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "1 secret(s)")
}

func TestCheckSecretTypeFilter_ListErrorDoesNotFail(t *testing.T) {
	for _, strict := range []bool{false, true} {
		clearDeleteEnv(t)
		client := fake.NewClientset()
		client.PrependReactor("list", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("secrets is forbidden")
		})
		l, hook := newCheckLogger()
		err := checkSecretTypeFilter(context.Background(), l, client, string(corev1.SecretTypeTLS), strict, secretTypeCheckPageSize)
		require.NoError(t, err, "strict=%v", strict)
		last := hook.LastEntry()
		require.NotNil(t, last)
		assert.Equal(t, log.WarnLevel, last.Level)
		assert.Contains(t, last.Message, "could not check")
	}
}
