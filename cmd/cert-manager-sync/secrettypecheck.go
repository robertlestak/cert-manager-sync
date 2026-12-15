package main

import (
	"context"
	"fmt"

	"github.com/robertlestak/cert-manager-sync/pkg/state"
	log "github.com/sirupsen/logrus"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// secretTypeCheckPageSize bounds each List call of the startup check, so it
// never holds more than one page of secrets in memory at a time.
const secretTypeCheckPageSize int64 = 500

// secretTypeFilterActive reports whether SECRET_TYPE_FILTER restricts the
// informer; it mirrors the condition in secretListOptions.
func secretTypeFilterActive(secretType string) bool {
	return secretType != "" && secretType != "none"
}

// checkSecretTypeFilter warns about secrets the type filter hides from the
// informer but which the operator would otherwise act on: those carrying its
// finalizer (their deletion will hang) or set up to sync (their renewals will
// stop syncing). It pages through secrets with the field selector
// type!=<secretType>.
//
// It returns an error only when strict is set and affected secrets were found.
// A failure of the check itself is logged as a warning and never returns an
// error, so it cannot stop the operator.
func checkSecretTypeFilter(ctx context.Context, l *log.Entry, client kubernetes.Interface, secretType string, strict bool, pageSize int64) error {
	if !secretTypeFilterActive(secretType) {
		return nil
	}
	l = l.WithField("secretTypeFilter", secretType)
	l.Info("checking for secrets hidden by SECRET_TYPE_FILTER")

	affected := 0
	opts := metav1.ListOptions{
		FieldSelector: "type!=" + secretType,
		Limit:         pageSize,
	}
	for {
		list, err := client.CoreV1().Secrets(metav1.NamespaceAll).List(ctx, opts)
		if err != nil {
			l.WithError(err).Warn("could not check for secrets hidden by SECRET_TYPE_FILTER; skipping the check")
			return nil
		}
		for i := range list.Items {
			if warnHiddenSecret(l, &list.Items[i], secretType) {
				affected++
			}
		}
		if list.Continue == "" {
			break
		}
		opts.Continue = list.Continue
	}

	sl := l.WithField("affected", affected)
	if affected == 0 {
		sl.Info("no secrets hidden by SECRET_TYPE_FILTER need the operator")
		return nil
	}
	sl.Warnf("%d secret(s) hidden by SECRET_TYPE_FILTER need the operator; set SECRET_TYPE_FILTER=none or migrate them to type %s", affected, secretType)
	if strict {
		return fmt.Errorf("SECRET_TYPE_FILTER_STRICT: %d secret(s) are not of type %s but need the operator", affected, secretType)
	}
	return nil
}

// warnHiddenSecret logs a warning and returns true if s is in the operator's
// namespace scope and carries its finalizer or would be synced by it.
func warnHiddenSecret(l *log.Entry, s *v1.Secret, secretType string) bool {
	// The server applies the field selector; this guards against a client
	// (or fake) that does not.
	if string(s.Type) == secretType || !state.NamespaceWatched(s.Namespace) {
		return false
	}
	finalizer := state.HasFinalizer(s)
	synced := state.SecretWatched(s)
	if !finalizer && !synced {
		return false
	}
	sl := l.WithFields(log.Fields{
		"namespace":    s.Namespace,
		"name":         s.Name,
		"type":         string(s.Type),
		"hasFinalizer": finalizer,
		"syncEnabled":  synced,
	})
	switch {
	case finalizer && synced:
		sl.Warn("secret is hidden by SECRET_TYPE_FILTER: its renewals will stop syncing, and deleting it will hang on the operator finalizer")
	case finalizer:
		sl.Warn("secret is hidden by SECRET_TYPE_FILTER: deleting it will hang on the operator finalizer")
	default:
		sl.Warn("secret is hidden by SECRET_TYPE_FILTER: its renewals will stop syncing")
	}
	return true
}
