#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <inttypes.h>



#ifdef _WIN32
#define DLL_EXPORT __declspec(dllexport)
#else
#define DLL_EXPORT __attribute__((visibility("default")))
#endif



/**
 * My first implementation of family of SHA3 algorithms (SHA3_224, SHA3_256, SHA3_384, SHA3_512, SHAKE_128 and SHAKE_256).
 *
 *
 * For educational purposes only, do not use in production.
 *
 *
 **/


DLL_EXPORT void UpdateState(uint64_t *state, uint64_t *inputData, size_t inputLength, int rWords, int *result, size_t outputBytes);


/**
 * Takes array of uint64_t and prints all its values on separate rows.
 *
 * state: pointer to uin64_t array
 * stateLength: length of state array
 *
 *
 **/
static void PrintState(uint64_t *state, size_t stateLength){
	printf("\n");
	for (int x = 0; x < stateLength; x++){
		printf("%" PRIu64 "\n", state[x]);
	}
	printf("\n");

}

/**
 * Algorithm θ as described in chapter 3.2.1
 * The effect of θ is to XOR each bit in the state with the parities of two columns in the array.
 *
 * state: Keccak state array
 *
 *
 **/
static void _Algorithm1(uint64_t *state){
	uint64_t parity[5];
	memset(parity, 0, sizeof(parity));

	for (int x = 0; x < 5; x++){
			for (int z = 63; z >= 0; z--){
				for (int y = 0; y < 5; y++){
					parity[x] ^= state[x + 5*y] & (1ULL << z);
			}
		}
	}


	for (int x = 0; x < 5; x++){
		for (int y = 0; y < 5; y++){
				state[x + 5*y] ^= parity[(x + 4) % 5] ^ (parity[(x + 1) % 5] << 1 | parity[(x + 1) % 5]  >> 63);
		}
	}
}

/**
 * Algorithm ρ as described in chapter 3.2.2
 * The effect of ρ is to rotate the bits of each lane by a length, called the offset, which depends on
 * the fixed x and y coordinates of the lane
 *
 * state: Keccak state array
 *
 **/
static void _Algorithm2(uint64_t *state){
	int offset_table[] = {0, 63, 2, 36, 37, 28, 20, 58, 9, 44, 61, 54, 21, 39, 25, 23, 19, 49, 43, 56, 46, 62, 3, 8, 50};

	for (int s = 1; s < 25; s++){
		state[s] = (state[s]  >> offset_table[s]) | (state[s]  << (64 - offset_table[s]));
	}

}

/**
 * Algorithm π as described in chapter 3.2.3
 * The effect of π is to rearrange the positions of the lanes.
 *
 * state: Keccak state array
 **/
static void _Algorithm3(uint64_t *state){
	int permutations_table[] = {5, 3, 18, 17, 11, 7, 10, 1, 6, 9, 22, 14, 20, 2, 12, 13, 19, 23, 15, 4, 24, 21, 8, 16};

	uint64_t tmp = state[5];

	for (int s = 0; s < 23; s++){
		state[permutations_table[s]] = state[permutations_table[s+1]];
	}
	state[16] = tmp;
}


/**
 * Algorithm χ as described in chapter 3.2.4
 * The effect of χ is to XOR each bit with a non-linear function of two other bits in its row
 *
 * state: Keccak state array
 *
 **/
static void _Algorithm4(uint64_t *state){

	uint64_t first_x, second_x;

	for (int y = 0; y < 5; y++){
		first_x = state[5 * y];
		second_x = state[5 * y + 1];

		for (int x = 0; x < 3; x++){
			state[x + 5 * y] ^= ~state[x + 1 + 5 * y] & state[x + 2 + 5 * y];
		}
		state[3 + 5 * y] ^= ~state[4 + 5 * y] & first_x;
		state[4 + 5 * y] ^= ~first_x & second_x;

	}

}

/**
 * Algorithm ι as described in chapter 3.2.5
 * The effect of ι is to modify some of the bits of Lane (0, 0) in a manner that depends on the round index ir.
 *
 * state: Keccak state array
 * round: current round index
 *
 **/
static void _Algorithm5(uint64_t *state, int round){
	uint64_t round_constants[] = {1, 32898, 9223372036854808714U, 9223372039002292224U, 32907, 2147483649, 9223372039002292353U, 9223372036854808585U, 138, 136, 2147516425, 2147483658, 2147516555, 9223372036854775947U, 9223372036854808713U, 9223372036854808579U, 9223372036854808578U, 9223372036854775936U, 32778, 9223372039002259466U, 9223372039002292353U, 9223372036854808704U, 2147483649, 9223372039002292232U};

	state[0] ^= round_constants[round];

}

/**
 * Performs all rounds of Keccak-p permutation (sponge).
 *
 * state: Keccak state array
 *
 **/
static void _ComputeAllRounds(uint64_t *state){
	for (int r = 0; r < 24; r++){
		_Algorithm1(state);
		_Algorithm2(state);
		_Algorithm3(state);
		_Algorithm4(state);
		_Algorithm5(state, r);
		}
}


/**
 * Extracts result of required length and sets it to result array.
 *
 * state: Keccak state array
 * result: array of integers for storing result
 * expectedBytes: length of required result
 * roundExtractLength: how many bytes can be extracted before Keccak permutation is needed.
 **/
static void _GetFullResult(uint64_t *state, int *result, size_t expectedBytes, int roundExtractLength){
	int current_bytes = 0;
	int total_bytes = 0;
	int current_state_row = 0;

	while (total_bytes < expectedBytes){
		while (current_bytes < roundExtractLength){
			for (int i = 0; i < 8; i++) {
				result[total_bytes] = (state[current_state_row] >> (i * 8)) & 0xFF;
				current_bytes++;
				total_bytes++;

				if (current_bytes == roundExtractLength){
					break;
				}

			}
			current_state_row++;
		}
		_ComputeAllRounds(state);
		current_state_row = 0;
		current_bytes = 0;
	}
}

/**
 * Transforms input from string to array of uint64_t, applies domain separation bits and padding (optional)
 * and saves result into inputBuffer.
 *
 * input: input string to compute hash from
 * inputBuffer: array of uint64_t to save transformed data into
 * allocatedBuffer: allocated length of inputBuffer
 * usedBuffer: used length of inputBuffer
 * r: Keccak parameter "r"ate (in 64bit words)
 * applyPadding: should 10*1 padding be applied? (1 - yes, 0 - no)
 * domainSeparation: domain separation bits for SHA3 / SHAKE versions of algorithms
 *
 **/
static void _PrepareInput(char *input, uint64_t *inputBuffer, size_t *allocatedBuffer, size_t *usedBuffer, int r, int applyPadding, uint64_t domainSeparation){
	uint64_t currentPart = 0;
	int tmp;
	int j = 0;

	for (int i = 0; i < strlen(input); i++){
		tmp = input[i];
		currentPart ^= ((uint64_t)tmp << j);
		j += 8;

		if (j > 56){
			inputBuffer[*usedBuffer] = currentPart;
			*usedBuffer += 1;
			currentPart = 0;
			j = 0;
			if (*usedBuffer == *allocatedBuffer){
				*allocatedBuffer += r;
				uint64_t *temp = (uint64_t*)realloc(inputBuffer, *allocatedBuffer * sizeof(uint64_t));
				for (int i = *allocatedBuffer -r + 1; i < *allocatedBuffer; i++){
					inputBuffer[i] = 0;
				}
				inputBuffer = temp;
			}

		}
	}
	if (j != 0){
		inputBuffer[*usedBuffer] = currentPart;
	}

	if (applyPadding == 1){
		inputBuffer[*usedBuffer] ^= (domainSeparation << j);
		inputBuffer[*allocatedBuffer-1] ^= 9223372036854775808U;
	}



}

/*
 * Implementation of Keccak permutation based on https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.202.pdf.
 *
 * input: String input to compute hash from
 * d: length of expected output
 * r: "r"ate parameter
 * domainSeparation: domain separation bits (for SHA3 / SHAKE versions of algorithm).
 *
 * */
static void _Keccak(char *input, size_t d, int r, uint64_t domainSeparation){
	uint64_t state[25]; // 1D array of state, number = x + 5y;

	size_t allocatedBuffer = r;
	size_t usedBuffer = 0;
	uint64_t *inputBuffer = (uint64_t*)malloc(r * sizeof(uint64_t));
	if (inputBuffer == NULL){
		return;
	}

	size_t currentlyProcessed = 0;

	memset(state, 0, sizeof(state));
	memset(inputBuffer, 0, r * sizeof(uint64_t));


	size_t ResultSize = ((d/(8*r))+1)*r*8;

	int *result = (int*)malloc(ResultSize * sizeof(int));
	if (result == NULL){
		return;
	}

	memset(result, 0, sizeof(result));

	_PrepareInput(input, inputBuffer, &allocatedBuffer, &usedBuffer, r, 1, domainSeparation);

	UpdateState(state, inputBuffer, allocatedBuffer, r, result, d);


	for (int i = 0; i < d; i++){
		printf("%02x", result[i]);
	}

	free(inputBuffer);
	free(result);

}

/**
 * Implementation of SHA3_224 algorithm. For educational purposes only, do not use in production.
 *
 * input: String input to compute hash from
 *
 **/
void SHA3_224(char *input){
	int d = 28; // bytes
	int r = 18; // 8 bytes words
	uint64_t domainSeparation = 6ULL;
	_Keccak(input, d, r, domainSeparation);
}


/**
 * Implementation of SHA3_256 algorithm. For educational purposes only, do not use in production.
 *
 * input: String input to compute hash from
 *
 **/
void SHA3_256(char *input){
	int d = 32;
	int r = 17;
	uint64_t domainSeparation = 6ULL;
	_Keccak(input, d, r, domainSeparation);
}

/**
 * Implementation of SHA3_384 algorithm. For educational purposes only, do not use in production.
 *
 * input: String input to compute hash from
 *
 **/
void SHA3_384(char *input){
	int d = 48;
	int r = 13;
	uint64_t domainSeparation = 6ULL;
	_Keccak(input, d, r, domainSeparation);
}

/**
 * Implementation of SHA3_512 algorithm. For educational purposes only, do not use in production.
 *
 * input: String input to compute hash from
 *
 **/
void SHA3_512(char *input){
	int d = 64;
	int r = 9;
	uint64_t domainSeparation = 6ULL;
	_Keccak(input, d, r, domainSeparation);
}

/**
 * Implementation of SHAKE_128 algorithm. For educational purposes only, do not use in production.
 *
 * input: String input to compute hash from
 * outputBytes: expected output length in bytes
 *
 **/
void SHAKE_128(char *input, size_t outputBytes){
	int r = 21;
	uint64_t domainSeparation = 31ULL;
	_Keccak(input, outputBytes, r, domainSeparation);
}

/**
 * Implementation of SHAKE_256 algorithm. For educational purposes only, do not use in production.
 *
 * input: String input to compute hash from
 * outputBytes: expected output length in bytes
 *
 **/
void SHAKE_256(char *input, size_t outputBytes){
	int r = 17;
	uint64_t domainSeparation = 31ULL;
	_Keccak(input, outputBytes, r, domainSeparation);
}

/*
 * Handles merging preprocessed input into state array, calls fuction to compute Keccak-permutations.
 *
 * state: Keccak state array
 * inputBuffer: prepared inputBuffer
 * inputLength: length of inputBuffer
 * rWords: Keccak parameter "r" (in 64bit words)
 * result: array of integers for storing result
 * outputBytes: expected length of output
 *
 * */
void UpdateState(uint64_t *state, uint64_t *inputBuffer, size_t inputLength, int rWords, int *result, size_t outputBytes){
	size_t processedInput = 0;
	size_t computedOutputLength = 0;

	while (processedInput < inputLength){
		for (int i = 0; i < rWords; i++){
			state[i] ^= inputBuffer[processedInput];
			processedInput++;
		}
		_ComputeAllRounds(state);
	}

	_GetFullResult(state, result, outputBytes, rWords*8);

}


int main(int argc, char *argv[]){
	if (argc < 2){
		perror("Not enough arguments");
		return 1;
	} else if (argc > 4){
		perror("Too many arguments");
		return 1;
	}


	char *input;
	if (argc < 3){
		input = "";
	} else {
		input = malloc(strlen(argv[2]) + 1);
		if (input == NULL) {
			perror("Failed to allocate memory");
			return 1;
		}
		strcpy(input, argv[2]);
	}

	int outputLength = 0;
	if (argc == 4) {
		char *endptr;
		outputLength = strtol(argv[3], &endptr, 10);
		if (*endptr) {
			perror("Invalid output length");
			free(input);
			return 1; // exit the program
		}
	}

	if (strcmp(argv[1], "SHA3_224") == 0){
		SHA3_224(input);
	} else if (strcmp(argv[1], "SHA3_256") == 0){
		SHA3_256(input);
	} else if (strcmp(argv[1], "SHA3_384") == 0){
		SHA3_384(input);
	} else if (strcmp(argv[1], "SHA3_512") == 0){
		SHA3_512(input);
	} else if (strcmp(argv[1], "SHAKE_128") == 0){
		SHAKE_128(input, outputLength);
	} else if (strcmp(argv[1], "SHAKE_256") == 0){
		SHAKE_256(input, outputLength);
	} else {
		perror("Invalid algorithm");
		return 1;
	}

	printf("\n");

}

