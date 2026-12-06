package service

import (
	"context"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type RPCGateway struct {
	grpc_health_v1.UnimplementedHealthServer
	Gateway  *Gateway
	Backends []grpc_health_v1.HealthClient
	next     atomic.Uint64
}

func (g *RPCGateway) Check(ctx context.Context, r *grpc_health_v1.HealthCheckRequest) (*grpc_health_v1.HealthCheckResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, g.Gateway.Timeout)
	defer cancel()
	md, _ := metadata.FromIncomingContext(ctx)
	if len(md.Get("authorization")) != 1 {
		return nil, status.Error(codes.Unauthenticated, "authorization required")
	}
	_, code := g.Gateway.authorize(ctx, md.Get("authorization")[0])
	if code != 200 {
		c := codes.Unavailable
		if code == 401 {
			c = codes.Unauthenticated
		}
		if code == 429 {
			c = codes.ResourceExhausted
		}
		return nil, status.Error(c, "access denied")
	}
	if len(g.Backends) == 0 {
		return nil, status.Error(codes.Unavailable, "no upstream")
	}
	i := (g.next.Add(1) - 1) % uint64(len(g.Backends))
	// Do not forward incoming metadata (in particular the bearer token).
	outCtx, cancelOut := context.WithTimeout(context.Background(), time.Until(deadline(ctx)))
	defer cancelOut()
	stop := context.AfterFunc(ctx, cancelOut)
	defer stop()
	return g.Backends[i].Check(outCtx, r)
}

func deadline(ctx context.Context) time.Time {
	d, ok := ctx.Deadline()
	if !ok {
		return time.Now().Add(2 * time.Second)
	}
	return d
}

func RPCClients(targets []string) ([]grpc_health_v1.HealthClient, func(), error) {
	var clients []grpc_health_v1.HealthClient
	var conns []*grpc.ClientConn
	cleanup := func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}
	for _, target := range targets {
		c, err := grpc.NewClient(target, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			cleanup()
			return nil, func() {}, err
		}
		conns = append(conns, c)
		clients = append(clients, grpc_health_v1.NewHealthClient(c))
	}
	return clients, cleanup, nil
}
