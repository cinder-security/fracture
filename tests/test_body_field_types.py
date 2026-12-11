from fracture.cli import _parse_body_fields, _parse_key_value_pairs


def test_boolean_false():
    assert _parse_body_fields(["stream=false"]) == {"stream": False}


def test_boolean_true():
    assert _parse_body_fields(["stream=true"]) == {"stream": True}


def test_integer_and_float():
    assert _parse_body_fields(["n=3", "t=0.7"]) == {"n": 3, "t": 0.7}


def test_null():
    assert _parse_body_fields(["x=null"]) == {"x": None}


def test_plain_text_stays_string():
    assert _parse_body_fields(["session_id=abc"]) == {"session_id": "abc"}


def test_quoted_number_forces_string():
    assert _parse_body_fields(['session_id="123"']) == {"session_id": "123"}


def test_json_object():
    assert _parse_body_fields(['options={"temperature":0}']) == {"options": {"temperature": 0}}


def test_empty_value_stays_empty_string():
    assert _parse_body_fields(["x="]) == {"x": ""}


def test_nan_and_infinity_stay_strings():
    assert _parse_body_fields(["a=NaN", "b=Infinity"]) == {"a": "NaN", "b": "Infinity"}


def test_headers_still_plain_strings():
    assert _parse_key_value_pairs(["X-Num=1", "X-Flag=false"], "header") == {"X-Num": "1", "X-Flag": "false"}
