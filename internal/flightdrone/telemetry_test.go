package flightdrone

import (
	"testing"
)

func TestAirspaceViolations(t *testing.T) {
	svc := &FlightDroneService{}
	mission := DroneMission{
		MissionID: "d-001",
		Waypoints: []DroneLogPoint{
			{WaypointIndex: 1, Latitude: 41.3110, Longitude: 69.2797, AltitudeRel: 50},  // Inside zone
			{WaypointIndex: 2, Latitude: 41.5000, Longitude: 69.5000, AltitudeRel: 120}, // Far outside
		},
	}
	zones := []RestrictedAirspace{
		{
			Name:      "Tashkent Gov Center VIP Area",
			CenterLat: 41.3110,
			CenterLon: 69.2797,
			RadiusM:   500,
			CeilingM:  100,
		},
	}

	violations := svc.CheckAirspaceViolations(mission, zones)
	if len(violations) != 1 {
		t.Fatalf("expected 1 violation detected, got %d", len(violations))
	}
}
