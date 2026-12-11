import React, { Component, type ErrorInfo, type ReactNode } from "react";
import { Pressable, Text, View } from "react-native";

export interface RenderFailureProps {
  readonly error: Error;
  readonly reset: () => void;
  readonly exit?: { readonly label: string; readonly onPress: () => void };
}

export function RenderFailureView({ error, reset, exit }: RenderFailureProps) {
  return (
    <View
      style={{
        flex: 1,
        backgroundColor: "#0b0c0f",
        alignItems: "center",
        justifyContent: "center",
        padding: 24,
        gap: 12,
      }}
    >
      <Text style={{ color: "#f0f0ed", fontSize: 17, fontWeight: "600" }}>
        Something went wrong
      </Text>
      <Text
        numberOfLines={4}
        style={{ color: "#969ba5", fontSize: 13, textAlign: "center" }}
      >
        {error.message || "Unexpected render error."}
      </Text>
      <View style={{ flexDirection: "row", gap: 10, marginTop: 4 }}>
        <Pressable
          onPress={reset}
          style={{
            backgroundColor: "#d6f25c",
            borderRadius: 10,
            paddingHorizontal: 16,
            paddingVertical: 10,
          }}
        >
          <Text style={{ color: "#151b0a", fontSize: 14, fontWeight: "600" }}>Retry</Text>
        </Pressable>
        {exit ? (
          <Pressable
            onPress={exit.onPress}
            style={{
              backgroundColor: "#1c2027",
              borderColor: "#343944",
              borderWidth: 1,
              borderRadius: 10,
              paddingHorizontal: 16,
              paddingVertical: 10,
            }}
          >
            <Text style={{ color: "#dfe3e9", fontSize: 14, fontWeight: "600" }}>
              {exit.label}
            </Text>
          </Pressable>
        ) : null}
      </View>
    </View>
  );
}

interface RenderErrorBoundaryProps {
  readonly children: ReactNode;
  readonly resetKeys?: ReadonlyArray<unknown>;
  readonly renderFallback?: (props: RenderFailureProps) => ReactNode;
}

interface RenderErrorBoundaryState {
  readonly error: Error | null;
}

export class RenderErrorBoundary extends Component<
  RenderErrorBoundaryProps,
  RenderErrorBoundaryState
> {
  override state: RenderErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): RenderErrorBoundaryState {
    return { error };
  }

  override componentDidCatch(_error: Error, _info: ErrorInfo): void {
    // Error stays local; zero third-party telemetry upload.
  }

  override componentDidUpdate(prevProps: RenderErrorBoundaryProps): void {
    if (this.state.error && this.props.resetKeys && prevProps.resetKeys) {
      const changed =
        this.props.resetKeys.length !== prevProps.resetKeys.length ||
        this.props.resetKeys.some((k, idx) => !Object.is(k, prevProps.resetKeys![idx]));
      if (changed) {
        this.setState({ error: null });
      }
    }
  }

  private readonly handleReset = () => {
    this.setState({ error: null });
  };

  override render(): ReactNode {
    if (this.state.error) {
      const fallbackProps: RenderFailureProps = {
        error: this.state.error,
        reset: this.handleReset,
      };
      return this.props.renderFallback ? (
        this.props.renderFallback(fallbackProps)
      ) : (
        <RenderFailureView {...fallbackProps} />
      );
    }
    return this.props.children;
  }
}
