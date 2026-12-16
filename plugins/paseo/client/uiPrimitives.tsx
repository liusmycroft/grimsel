import type { PluginTheme } from "@getpaseo/plugin";
import { Icon } from "@getpaseo/plugin/client/ui";
import type { ReactNode } from "react";
import { Platform, Pressable, Text, View } from "react-native";
import {
  getTonePalette,
  resolveFontSizes,
  type StatusTone,
} from "./themeHelpers";

export const MONOSPACE_FONT = Platform.OS === "ios" ? "Menlo" : "monospace";

export function StatusBadge({
  theme,
  label,
  tone = "muted",
  icon,
  showDot = false,
}: {
  theme: PluginTheme;
  label: string;
  tone?: StatusTone;
  icon?: string;
  showDot?: boolean;
}) {
  const palette = getTonePalette(theme, tone);
  const fonts = resolveFontSizes(theme);
  return (
    <View
      style={{
        flexDirection: "row",
        alignItems: "center",
        gap: 5,
        paddingHorizontal: 8,
        paddingVertical: 3,
        borderRadius: 999,
        borderWidth: 1,
        borderColor: palette.borderColor,
        backgroundColor: palette.backgroundColor,
        alignSelf: "flex-start",
      }}
    >
      {showDot ? (
        <View
          style={{
            width: 6,
            height: 6,
            borderRadius: 3,
            backgroundColor: palette.dotColor,
          }}
        />
      ) : null}
      {icon ? <Icon name={icon} size={12} color={palette.textColor} /> : null}
      <Text
        numberOfLines={1}
        style={{
          color: palette.textColor,
          fontSize: fonts.sm,
          fontWeight: "600",
        }}
      >
        {label}
      </Text>
    </View>
  );
}

export function ActionButton({
  theme,
  label,
  icon,
  tone = "muted",
  solid = false,
  disabled = false,
  compact = false,
  onPress,
}: {
  theme: PluginTheme;
  label: string;
  icon?: string;
  tone?: StatusTone;
  solid?: boolean;
  disabled?: boolean;
  compact?: boolean;
  onPress: () => void;
}) {
  const fonts = resolveFontSizes(theme);
  const palette = getTonePalette(theme, tone);
  const isAccentSolid = solid && tone === "accent";
  const backgroundColor = isAccentSolid
    ? theme.colors.accent
    : solid && tone === "danger"
      ? theme.colors.statusDanger
      : solid && tone === "success"
        ? theme.colors.statusSuccess
        : theme.colors.surface2;
  const textColor = isAccentSolid
    ? theme.colors.accentForeground
    : solid && (tone === "danger" || tone === "success")
      ? theme.colors.accentForeground
      : tone === "muted"
        ? theme.colors.foreground
        : palette.textColor;
  const borderColor = solid ? backgroundColor : palette.borderColor;

  return (
    <Pressable
      accessibilityRole="button"
      accessibilityLabel={label}
      disabled={disabled}
      onPress={onPress}
      style={({ pressed }) => ({
        flexDirection: "row",
        alignItems: "center",
        justifyContent: "center",
        gap: 6,
        paddingHorizontal: compact ? 10 : 12,
        paddingVertical: compact ? 6 : 8,
        borderRadius: 8,
        borderWidth: 1,
        borderColor,
        backgroundColor,
        opacity: disabled ? 0.45 : pressed ? 0.78 : 1,
      })}
    >
      {icon ? <Icon name={icon} size={14} color={textColor} /> : null}
      <Text
        numberOfLines={1}
        style={{
          color: textColor,
          fontSize: fonts.sm,
          fontWeight: "600",
        }}
      >
        {label}
      </Text>
    </Pressable>
  );
}

export function AlertBanner({
  theme,
  tone,
  title,
  message,
  icon,
  trailing,
}: {
  theme: PluginTheme;
  tone: StatusTone;
  title: string;
  message?: string | null;
  icon?: string;
  trailing?: ReactNode;
}) {
  const fonts = resolveFontSizes(theme);
  const palette = getTonePalette(theme, tone);
  return (
    <View
      style={{
        padding: 12,
        borderRadius: 10,
        borderWidth: 1,
        borderColor: palette.borderColor,
        backgroundColor: theme.colors.surface1,
        gap: 6,
      }}
    >
      <View
        style={{
          flexDirection: "row",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 8,
        }}
      >
        <View style={{ flexDirection: "row", alignItems: "center", gap: 8, flex: 1 }}>
          <Icon
            name={icon ?? (tone === "danger" ? "AlertTriangle" : tone === "success" ? "CheckCircle" : "ShieldAlert")}
            size={16}
            color={palette.textColor}
          />
          <Text
            style={{
              color: palette.textColor,
              fontSize: fonts.base,
              fontWeight: "700",
              flex: 1,
            }}
          >
            {title}
          </Text>
        </View>
        {trailing}
      </View>
      {message ? (
        <Text
          style={{
            color: theme.colors.foregroundMuted,
            fontSize: fonts.sm,
            lineHeight: fonts.sm * 1.4,
          }}
        >
          {message}
        </Text>
      ) : null}
    </View>
  );
}

export function Card({
  theme,
  children,
  padding = 12,
  borderColor,
}: {
  theme: PluginTheme;
  children: ReactNode;
  padding?: number;
  borderColor?: string;
}) {
  return (
    <View
      style={{
        padding,
        borderRadius: 10,
        borderWidth: 1,
        borderColor: borderColor ?? theme.colors.border,
        backgroundColor: theme.colors.surface1,
        gap: 10,
      }}
    >
      {children}
    </View>
  );
}

export function MetricTile({
  theme,
  label,
  value,
  subValue,
  tone = "muted",
  minWidth = 110,
}: {
  theme: PluginTheme;
  label: string;
  value: string;
  subValue?: string;
  tone?: StatusTone;
  minWidth?: number;
}) {
  const fonts = resolveFontSizes(theme);
  const valueColor =
    tone === "danger"
      ? theme.colors.statusDanger
      : tone === "warning"
        ? theme.colors.statusWarning
        : tone === "success"
          ? theme.colors.statusSuccess
          : tone === "accent"
            ? theme.colors.accent
            : theme.colors.foreground;

  return (
    <View
      style={{
        flexGrow: 1,
        flexBasis: minWidth,
        padding: 10,
        borderRadius: 8,
        borderWidth: 1,
        borderColor: theme.colors.border,
        backgroundColor: theme.colors.surface2,
        gap: 3,
      }}
    >
      <Text
        numberOfLines={1}
        style={{
          color: theme.colors.foregroundMuted,
          fontSize: fonts.sm,
        }}
      >
        {label}
      </Text>
      <Text
        numberOfLines={1}
        style={{
          color: valueColor,
          fontSize: fonts.lg,
          fontWeight: "700",
        }}
      >
        {value}
      </Text>
      {subValue ? (
        <Text
          numberOfLines={1}
          style={{
            color: theme.colors.foregroundMuted,
            fontSize: fonts.sm,
          }}
        >
          {subValue}
        </Text>
      ) : null}
    </View>
  );
}

export function ProgressBar({
  theme,
  percent,
  tone,
}: {
  theme: PluginTheme;
  percent: number;
  tone: StatusTone;
}) {
  const clamped = Math.max(0, Math.min(100, Math.round(percent)));
  const fillColor =
    tone === "danger"
      ? theme.colors.statusDanger
      : tone === "warning"
        ? theme.colors.statusWarning
        : tone === "success"
          ? theme.colors.statusSuccess
          : theme.colors.accent;

  return (
    <View
      style={{
        height: 8,
        borderRadius: 4,
        backgroundColor: theme.colors.surface2,
        borderWidth: 1,
        borderColor: theme.colors.border,
        overflow: "hidden",
      }}
    >
      <View
        style={{
          height: "100%",
          width: `${clamped}%`,
          backgroundColor: fillColor,
        }}
      />
    </View>
  );
}

export function FilterChip({
  theme,
  label,
  active,
  onPress,
}: {
  theme: PluginTheme;
  label: string;
  active: boolean;
  onPress: () => void;
}) {
  const fonts = resolveFontSizes(theme);
  return (
    <Pressable
      accessibilityRole="button"
      accessibilityState={{ selected: active }}
      onPress={onPress}
      style={({ pressed }) => ({
        paddingHorizontal: 10,
        paddingVertical: 5,
        borderRadius: 999,
        borderWidth: 1,
        borderColor: active ? theme.colors.accent : theme.colors.border,
        backgroundColor: active ? theme.colors.accent : theme.colors.surface2,
        opacity: pressed ? 0.78 : 1,
      })}
    >
      <Text
        numberOfLines={1}
        style={{
          color: active ? theme.colors.accentForeground : theme.colors.foreground,
          fontSize: fonts.sm,
          fontWeight: active ? "700" : "500",
        }}
      >
        {label}
      </Text>
    </Pressable>
  );
}
