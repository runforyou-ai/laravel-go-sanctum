// Package sanctumtest provides test helpers for authenticating laraveltest.Client
// requests with simulated Sanctum personal access tokens.
package sanctumtest

import (
	"context"
	"slices"

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"

	sanctum "github.com/runforyou-ai/laravel-go-sanctum"
)

// ActingAs returns a copy of client authenticated as user with an in-memory Sanctum token
// carrying abilities (defaulting to ["*"] when none are provided).
// Both auth.User[U] and sanctum ability middleware see the authenticated user and token
// without inserting a row into the database.
func ActingAs[U any](client *laraveltest.Client, user *U, abilities ...string) *laraveltest.Client {
	granted := slices.Clone(abilities)
	if len(granted) == 0 {
		granted = []string{"*"}
	}
	abilitiesJSON := db.NewJSON(granted)
	token := &sanctum.PersonalAccessToken{
		TokenableType: model.MorphName[U](),
		Name:          "testing",
		Abilities:     &abilitiesJSON,
	}

	return client.ActingAs(user).WithContext(func(ctx context.Context) context.Context {
		return sanctum.WithToken(ctx, token)
	})
}

// ActingAsWithAbilities is like ActingAs, but passing zero abilities attaches a token with an empty ability list.
func ActingAsWithAbilities[U any](client *laraveltest.Client, user *U, abilities ...string) *laraveltest.Client {
	granted := slices.Clone(abilities)
	if granted == nil {
		granted = []string{}
	}
	abilitiesJSON := db.NewJSON(granted)
	token := &sanctum.PersonalAccessToken{
		TokenableType: model.MorphName[U](),
		Name:          "testing",
		Abilities:     &abilitiesJSON,
	}

	return client.ActingAs(user).WithContext(func(ctx context.Context) context.Context {
		return sanctum.WithToken(ctx, token)
	})
}
