import { expect, mock, test } from 'bun:test';
import React from 'react';
import { TextInput as NativeTextInput } from 'react-native';
import { act, create } from 'react-test-renderer';
import { TextInput } from './text-input';

test('iOS read-only previews do not echo to the Guest or consume edit revisions', async () => {
  const sync = { eventCount: 0, onEdit: mock(() => {}) };
  const input = (value: string, editable: boolean) => (
    <TextInput multiline value={value} editable={editable} __keelTextInput={sync} />
  );
  let renderer: ReturnType<typeof create> | undefined;
  const field = () => renderer!.root.findByType(NativeTextInput);
  const change = (text: string) => act(() => {
    field().props.onChange?.({ nativeEvent: { text } });
  });

  try {
    await act(async () => { renderer = create(input('one', false)); });
    change('one');
    expect(sync.onEdit).not.toHaveBeenCalled();
    await act(async () => { renderer!.update(input('one two', false)); });
    expect(field().props.value).toBe('one two');
    change('one two');
    await act(async () => { renderer!.update(input('one two', true)); });
    change('one two!');
    expect(sync.onEdit.mock.calls).toEqual([[{ text: 'one two!', eventCount: 1 }]]);
  } finally {
    await act(async () => { renderer?.unmount(); });
  }
});

test('a new blur request blurs the native input once without replacing its ref', async () => {
  const blur = mock(() => {});
  const ref = React.createRef<React.ComponentRef<typeof NativeTextInput>>();
  const input = (blurRequest?: number) => <TextInput ref={ref} blurRequest={blurRequest} />;
  let renderer: ReturnType<typeof create> | undefined;
  try {
    await act(async () => { renderer = create(input(), { createNodeMock: () => ({ blur }) }); });
    expect(ref.current?.blur).toBe(blur);
    expect(blur).not.toHaveBeenCalled();
    await act(async () => { renderer!.update(input(1)); });
    expect(blur).toHaveBeenCalledTimes(1);
    await act(async () => { renderer!.update(input(1)); });
    await act(async () => { renderer!.update(input()); });
    await act(async () => { renderer!.update(input(1)); });
    await act(async () => { renderer!.update(input(0)); });
    await act(async () => { renderer!.update(input(1.5)); });
    expect(blur).toHaveBeenCalledTimes(1);
    await act(async () => { renderer!.update(input(2)); });
    expect(blur).toHaveBeenCalledTimes(2);
  } finally {
    await act(async () => { renderer?.unmount(); });
  }
  expect(ref.current).toBeNull();
});
